#include<iostream>
#include<cstdlib>
#include "nidps.h"

using namespace std;

#ifndef COLORS_H
#define COLORS_H

#include <string>

const string RED     = "\033[31m";
const string GREEN   = "\033[32m";
const string YELLOW  = "\033[33m";
const string MAGENTA = "\033[35m";
const string CYAN    = "\033[36m";
const string RESET   = "\033[0m";

const string BOLD    = "\033[1m";

#endif

void clear_screen()
{
	cout<<"\\033[2J\033[1;1H";
}

int main()
{
	int choice;
	string input_ip;
	while (true) 
	{
        	cout <<BOLD<<GREEN<< "\n$===================================" << endl;
        	cout <<BOLD<<GREEN<< "   NIDPS CLI Management Interface  " << endl;
        	cout <<BOLD<<GREEN<< "===================================" << endl;
        	cout <<BOLD<< "Status: " << (is_sniffer_running() ? "\033[32mRUNNING\033[0m" : "\033[31mSTOPPED\033[0m") << endl;
        	cout <<BOLD<<CYAN<< "-----------------------------------" << endl;
        	cout <<BOLD<<CYAN<< "1. Start IDS Engine" << endl;
        	cout <<BOLD<<CYAN<< "2. Stop IDS Engine" << endl;
        	cout <<BOLD<<CYAN<< "3. View Intrusion Logs" << endl;
        	cout <<BOLD<<CYAN<< "4. View Blocked IPs" << endl;
        	cout <<BOLD<<CYAN<< "5. Unblock an IP" << endl;
        	cout <<BOLD<<CYAN<< "6. Exit" << endl;
        	cout << "Select: ";
        	cin >> choice;
        	

		switch (choice) {
		    case 1:
		        start_sniffer_thread();
		        break;
		    case 2:
		        stop_sniffer_thread();
		        break;
		    case 3:
		        clear_screen();
		        cout <<BOLD<<YELLOW<< "--- Reading ids.log ---" << endl;
		        system("cat ids.log"); 
		        break;
		    case 4:
		        clear_screen();
		        cout <<BOLD<<RED<< "--- Currently Blocked IPs ---" << endl;
		        {
		            auto ips = get_blocked_ips();
		            if (ips.empty()) cout << "(None)" << endl;
		            for (const auto &ip : ips) cout << " - " << ip << endl;
		        }
		        break;
		    case 5:
		        cout << "Enter IP to unblock: ";
		        cin >> input_ip;
		        manual_unblock_ip(input_ip);
		        break;
		    case 6:
		        stop_sniffer_thread();
		        cleanup_blocks(); // Remove firewall rules before quitting
		        cout <<BOLD<<YELLOW<< "Exiting..." << endl;
		        return 0;
		    default:
		        cout <<BOLD<<RED<< "Invalid input." << endl;
		}
	    }
	    return 0;
}

