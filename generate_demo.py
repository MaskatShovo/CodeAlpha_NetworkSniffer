"""Write synthetic packets to disk. This script sends no network traffic."""

import argparse
from pathlib import Path
from scapy.all import ARP, ICMP, IP, IPv6, TCP, UDP, Ether, Raw, wrpcap


def demo_packets():
    ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    packets = [
        ethernet / IP(src="192.0.2.10", dst="192.0.2.20") / TCP(sport=50000, dport=8080, flags="PA") / Raw(b"LAB DEMO TCP\n"),
        ethernet / IP(src="192.0.2.20", dst="192.0.2.10") / UDP(sport=53000, dport=53001) / Raw(b"LAB DEMO UDP"),
        ethernet / IP(src="192.0.2.10", dst="192.0.2.20") / ICMP() / Raw(b"LAB DEMO PING"),
        ethernet / ARP(psrc="192.0.2.10", pdst="192.0.2.20", hwsrc="02:00:00:00:00:01", hwdst="00:00:00:00:00:00"),
        ethernet / IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=50001, dport=443, flags="S"),
    ]
    # Fixed synthetic timestamps make the demonstration reproducible.
    for index, packet in enumerate(packets):
        packet.time = 1796083200 + index
    return packets


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output already exists; choose a new path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(args.output), demo_packets())
    print(f"Wrote 5 synthetic packets to {args.output}")
