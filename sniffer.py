"""Bounded packet summaries for live capture or offline PCAP analysis."""

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import ARP, ICMP, IP, IPv6, Raw, TCP, UDP, PcapReader, conf, sniff
from scapy.error import Scapy_Exception


def summarize(packet, preview_bytes=0):
    result = {"time": datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat(),
              "source": "-", "destination": "-", "protocol": "OTHER",
              "length": len(packet), "payload_preview": ""}
    network = packet.getlayer(IP) or packet.getlayer(IPv6)
    if network is not None:
        result.update(source=network.src, destination=network.dst, protocol=network.name)
    elif ARP in packet:
        result.update(source=packet[ARP].psrc, destination=packet[ARP].pdst, protocol="ARP")
    for layer, label in ((TCP, "TCP"), (UDP, "UDP"), (ICMP, "ICMP")):
        if layer in packet:
            result["protocol"] = label
            if layer in (TCP, UDP):
                result.update(source_port=packet[layer].sport, destination_port=packet[layer].dport)
            break
    if preview_bytes and Raw in packet:
        # Hex cannot inject terminal control characters from untrusted packet data.
        result["payload_preview"] = bytes(packet[Raw].load)[:preview_bytes].hex(" ")
    return result


def bounded_integer(minimum, maximum):
    def parse(value):
        number = int(value)
        if not minimum <= number <= maximum:
            raise argparse.ArgumentTypeError(f"must be between {minimum} and {maximum}")
        return number
    return parse


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list-interfaces", action="store_true")
    mode.add_argument("--interface", help="Explicit interface name for authorized live capture")
    mode.add_argument("--read", type=Path, help="Analyze a PCAP without live capture")
    parser.add_argument("--count", type=bounded_integer(1, 100000), default=100,
                        help="Maximum packets to process (default: 100)")
    parser.add_argument("--timeout", type=bounded_integer(1, 3600), default=30,
                        help="Live capture duration in seconds (default: 30)")
    parser.add_argument("--protocol", choices=("all", "tcp", "udp", "icmp", "arp"), default="all")
    parser.add_argument("--port", type=bounded_integer(1, 65535), help="Only TCP/UDP packets with this source or destination port")
    parser.add_argument("--payload-bytes", type=bounded_integer(0, 256), default=0,
                        help="Opt-in hex payload preview, up to 256 bytes")
    parser.add_argument("--json", action="store_true", help="Emit one JSON packet per line")
    args = parser.parse_args(argv)
    counts = Counter()
    selected_layer = {"tcp": TCP, "udp": UDP, "icmp": ICMP, "arp": ARP}.get(args.protocol)

    def accepts(packet):
        if selected_layer is not None and selected_layer not in packet:
            return False
        if args.port:
            transport = packet.getlayer(TCP) or packet.getlayer(UDP)
            return transport is not None and args.port in (transport.sport, transport.dport)
        return True

    def display(packet):
        item = summarize(packet, args.payload_bytes)
        counts[item["protocol"]] += 1
        if args.json:
            print(json.dumps(item))
        else:
            source = item["source"] + (f":{item['source_port']}" if "source_port" in item else "")
            destination = item["destination"] + (f":{item['destination_port']}" if "destination_port" in item else "")
            print(f"{item['time']} {item['protocol']:<6} {source} -> {destination} ({item['length']} bytes)")
            if item["payload_preview"]:
                print(f"  payload (hex): {item['payload_preview']}")

    try:
        if args.list_interfaces:
            print(conf.ifaces)
            return 0
        if args.read:
            # Own the handle even if Scapy rejects the header during construction.
            with args.read.open("rb") as stream:
                with PcapReader(stream) as packets:
                    for packet in packets:
                        if accepts(packet):
                            display(packet)
                            if sum(counts.values()) >= args.count:
                                break
        else:
            sniff(iface=args.interface, count=args.count, timeout=args.timeout,
                  lfilter=accepts, prn=display, store=False, promisc=False,
                  started_callback=lambda: print("Live capture ready.", file=sys.stderr, flush=True))
    except KeyboardInterrupt:
        print("Capture stopped.", file=sys.stderr)
    except (OSError, ValueError, EOFError, Scapy_Exception, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if args.interface:
            print("On Windows, check Npcap installation and capture permissions.", file=sys.stderr)
        return 1
    print(f"Processed {sum(counts.values())} packets: {dict(counts)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
