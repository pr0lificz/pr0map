import socket
from concurrent.futures import ThreadPoolExecutor
from scapy.all import *
from scapy.layers.inet import IP, TCP, UDP, ICMP
import argparse

tcp_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 8080, 8443]
udp_ports = [53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 1194, 4500, 5353]

   
def loud_scan(target, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    connect = s.connect_ex((target, port))
    
    if connect == 0:
        print(f'Port {port} open')
    else:
        print(f'Port {port} closed')

def quiet_scan(target, port):
    ip = IP(dst=target)
    tcp = TCP(dport=port)

    packet = ip / tcp
    
    res = sr1(packet, timeout=1, verbose=0)

    if res:
        if res.haslayer(TCP):
            if res[TCP].flags == 0x12:
                print(f'Port {port} open')
            elif res[TCP].flags == 0x14:
                print(f'Port {port} closed')
            else:
                print("Inconclusive")

def u_scan(target, port):
    ip = IP(dst=target)
    udp = UDP(dport=port)

    packet = ip / udp

    res = sr1(packet, timeout=1, verbose=0)
    
    if res:
        if res.haslayer(ICMP):
            print(f'Port {port} closed')
        else:
            print(f'Port {port} open/filtered')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(
                    prog='pr0map',
                    description='Simple CLI based port scanner')
               # positional argument
    parser.add_argument('-l', '--loud', action='store_true')      # option that takes a value
    parser.add_argument('-q', '--quiet', action='store_true')
    parser.add_argument('-u', '--udp', action='store_true')
    parser.add_argument('target') 
    args = parser.parse_args()
    target = args.target

    if args.loud:
        with ThreadPoolExecutor(max_workers=10) as executor:
            executor.map(lambda port: loud_scan(target, port), tcp_ports)
    elif args.quiet:
        with ThreadPoolExecutor(max_workers=10) as executor:
            executor.map(lambda port: quiet_scan(target, port), tcp_ports)
    elif args.udp:
        with ThreadPoolExecutor(max_workers=10) as executor:
            executor.map(lambda port: u_scan(target, port), udp_ports)
    else:
        parser.print_help()
