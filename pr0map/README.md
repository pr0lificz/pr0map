this is a simple port scanner made for educational purposes only

the use of this tool for scanning targets without consent is NOT okay

Requirements
- Python3
- scapy

Install
- pip install scapy

Usage
- sudo python3 pr0map.py -l <target>    # loud TCP scan
- sudo python3 pr0map.py -q <target>    # quiet SYN scan
- sudo python3 pr0map.py -u <target>    # UDP scan
- sudo python3 pr0map.py --help         # show help

Example Usage:
sudo python3 pr0map.py -l 192.168.0.1