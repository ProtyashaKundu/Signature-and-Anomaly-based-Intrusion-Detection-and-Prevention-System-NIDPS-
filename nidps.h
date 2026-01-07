#ifndef NIDPS_H
#define NIDPS_H

#include <string>
#include <vector>
#include <set>

using namespace std;

void start_sniffer_thread();
void stop_sniffer_thread();
bool is_sniffer_running();

vector<string> get_blocked_ips();

void manual_unblock_ip(string ip);
void cleanup_blocks();

#endif
