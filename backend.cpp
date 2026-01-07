#include "nidps.h"
#include <iostream>
#include <fstream>
#include <thread>
#include <mutex>
#include <map>
#include <algorithm>
#include <pcap.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <atomic>

atomic<bool> is_running(false);
set<string> blocked_ips;
mutex state_mutex;

struct PacketRecord
{
	time_t timestamp;
	int port;
	uint8_t flags;
};

map<string, vector<PacketRecord>> port_scan_history;
map<string, vector<PacketRecord>> os_finger_history;

string get_time_str()
{
	time_t now=time(0);
	char buf[80];
	strftime(buf,sizeof(buf),"%d-%m-%y %H:%M:%S", localtime(&now));
	return string(buf);
}

void log_intrusion(string type, string ip, string details, int duration)
{
	ofstream log_file("ids.log", ios::app);
	if(log_file.is_open())
	{
		log_file<<get_time_str()<<" "<<type<<" "<<ip<<"-"<<details<<"Span: "<<duration<<"s"<<endl;
	}
}

void block_ip_internal(string ip)
{
	lock_guard<mutex> lock(state_mutex);
	if(blocked_ips.find(ip)==blocked_ips.end())
	{
		string cmd="iptables -A INPUT -s"+ip+" -j DROP";
		system(cmd.c_str());
		blocked_ips.insert(ip);
		cout<<"\n[ALERT] Blocekd Malicious IP: "<<ip<<endl;
	}
}

vector<string> get_blocked_ips() 
{
    lock_guard<mutex> lock(state_mutex);
    return vector<string>(blocked_ips.begin(), blocked_ips.end());
}

void manual_unblock_ip(string ip) 
{
    lock_guard<mutex> lock(state_mutex);
    if (blocked_ips.find(ip) != blocked_ips.end()) 
    {
        string cmd = "iptables -D INPUT -s " + ip + " -j DROP";
        system(cmd.c_str());
        blocked_ips.erase(ip);
        cout  << "[INFO] Unblocked IP: " << ip << endl;
    } 
    else 
    {
        cout << "[INFO] IP was not blocked."<< endl;
    }
}

void cleanup_blocks()
{
	lock_guard<mutex> lock(state_mutex);
	for(const auto &ip:blocked_ips)
	{
		string cmd="iptables -D INPUT -s "+ip+" -j DROP";
		system(cmd.c_str());
	}
	blocked_ips.clear();
}


bool is_sniffer_running()
{
	return is_running;
}
void stop_sniffer_thread()
{
	is_running=false;
}

void process_packet(string src_ip, int dst_port, uint8_t flags)
{
	time_t now=time(0);
	auto &ps_hist=port_scan_history[src_ip];
	ps_hist.push_back({now, dst_port,0});
	ps_hist.erase(std::remove_if(ps_hist.begin(), ps_hist.end(), [now](const PacketRecord &r) { return (now - r.timestamp) > 15; }), ps_hist.end());
	set<int> unique_ports;
	for(const auto &r: ps_hist) unique_ports.insert(r.port);
	if(unique_ports.size()>6)
	{
		log_intrusion("PortScanning",src_ip,"Excessve unique ports", 15);
		block_ip_internal(src_ip);
		ps_hist.clear();
		return;
	}
	
	auto &os_hist=os_finger_history[src_ip];
	os_hist.push_back({now,0,flags});
	os_hist.erase(std::remove_if(os_hist.begin(), os_hist.end(), [now](const PacketRecord &r) { return (now - r.timestamp) > 20; }), os_hist.end());
	set<uint8_t> unique_flags;
	for(const auto &r:os_hist) unique_flags.insert(r.flags);
	if(unique_flags.size()>=5)
	{
		log_intrusion("OSFingerprinting", src_ip,"High flag variance",20);
		block_ip_internal(src_ip);
		os_hist.clear();
	}
}

void pcall_callback(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
{
	struct ether_header *eth=(struct ether_header *) packet;
	if(ntohs(eth->ether_type)!=ETHERTYPE_IP)
		return;
	struct ip *iph=(struct ip *)(packet+14);
	if(iph->ip_p!=IPPROTO_TCP)
		return;
	
	struct tcphdr *tcph=(struct tcphdr *)(packet+14+(iph->ip_hl*4));
	string src_ip=inet_ntoa(iph->ip_src);
	
	{
		lock_guard<mutex> lock(state_mutex);
		if(blocked_ips.find(src_ip)!=blocked_ips.end())
			return;
	}
	process_packet(src_ip,ntohs(tcph->dest),tcph->th_flags);	
}

void sniffer_loop()
{
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *handle=pcap_open_live("any",BUFSIZ,1,1000,errbuf);
	if(!handle)
	{
		cerr<<"Error opening pcap: "<<errbuf<<endl;
		is_running=false;
	}
	
	struct bpf_program fp;
	if(pcap_compile(handle, &fp,"tcp",0,PCAP_NETMASK_UNKNOWN)!=-1)
	{
		pcap_setfilter(handle,&fp);
	}
	cout<<"[BACKEND] Sniffer started."<<endl;
	while(is_running)
	{
		pcap_dispatch(handle,1,pcall_callback,NULL);		
	}
	pcap_close(handle);
	cout<<"[BACKEND] Sniffer stopped"<<endl;
}

void start_sniffer_thread()
{
	if(!is_running)
	{
		is_running=true;
		thread t(sniffer_loop);
		t.detach();
	}
}









