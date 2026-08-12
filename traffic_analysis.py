"""
Project 3: Network Traffic Analysis
Requires: scapy  (pip install scapy)
Run with elevated privileges (sudo) since it captures live packets.

This script performs a basic live packet capture and reports:
  - Protocol breakdown (TCP/UDP/ICMP/other)
  - Top talkers by source IP
  - Any suspicious plaintext traffic on common ports (HTTP, Telnet, FTP)

Alternative: analyze an existing .pcap file instead of live capture by
setting PCAP_FILE below.
"""

from scapy.all import sniff, IP, TCP, UDP, ICMP, rdpcap
from collections import Counter

PCAP_FILE = None          # set to a filename e.g. "capture.pcap" to analyze offline
LIVE_PACKET_COUNT = 100   # number of packets to capture live if PCAP_FILE is None

protocol_counter = Counter()
src_ip_counter = Counter()
suspicious_ports = {80: "HTTP", 21: "FTP", 23: "Telnet"}
suspicious_hits = []


def process_packet(pkt):
    if IP in pkt:
        src_ip_counter[pkt[IP].src] += 1

        if TCP in pkt:
            protocol_counter["TCP"] += 1
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            for port, name in suspicious_ports.items():
                if sport == port or dport == port:
                    suspicious_hits.append(f"{pkt[IP].src} -> {pkt[IP].dst} ({name}, port {port})")
        elif UDP in pkt:
            protocol_counter["UDP"] += 1
        elif ICMP in pkt:
            protocol_counter["ICMP"] += 1
        else:
            protocol_counter["Other"] += 1


def print_report():
    print("\n===== Traffic Analysis Report =====")
    print("\nProtocol breakdown:")
    for proto, count in protocol_counter.most_common():
        print(f"  {proto}: {count}")

    print("\nTop 5 source IPs:")
    for ip, count in src_ip_counter.most_common(5):
        print(f"  {ip}: {count} packets")

    print("\nSuspicious plaintext-protocol traffic detected:")
    if suspicious_hits:
        for hit in suspicious_hits[:20]:
            print(f"  {hit}")
    else:
        print("  None detected")


def main():
    if PCAP_FILE:
        print(f"[*] Reading packets from {PCAP_FILE} ...")
        packets = rdpcap(PCAP_FILE)
        for pkt in packets:
            process_packet(pkt)
    else:
        print(f"[*] Capturing {LIVE_PACKET_COUNT} live packets (requires root)...")
        sniff(prn=process_packet, count=LIVE_PACKET_COUNT, store=False)

    print_report()


if __name__ == "__main__":
    main()
