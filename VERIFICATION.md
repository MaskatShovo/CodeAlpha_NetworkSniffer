# Verification record

Date: December 1, 2026 (Asia/Dhaka).
Environment: Windows, Python 3.13.0, Scapy 2.8.0, Npcap 1.90 installed and running.

## Executed checks

`python -W error::ResourceWarning -m unittest discover -s tests -v`

Result: 6 tests passed (including the subsequently added TCP/UDP port-filter test).

- Offline PCAP reading with a TCP filter and one-packet limit returns the expected source and destination port.
- Payload is hidden by default; opt-in preview is bounded and hexadecimal, including terminal-control bytes.
- ARP and IPv6 source addresses are recognized.
- Missing files return failure without a completed packet summary.
- Empty and invalid capture headers return failure and release their file handles.

`python generate_demo.py output/demo.pcap`

Result: generated five synthetic Ethernet packets without transmitting traffic.

`python sniffer.py --read output/demo.pcap --payload-bytes 16`

Result: five packets processed; protocol totals TCP=2, UDP=1, ICMP=1, ARP=1. Source/destination fields, fixed UTC timestamps, lengths and bounded payload previews displayed.

`python sniffer.py --read output/demo.pcap --protocol tcp --count 1 --json`

Result: one JSON record, IPv4 source 192.0.2.10, destination 192.0.2.20, destination port 8080; payload hidden.

`python sniffer.py --help`

Result: usage and argument descriptions displayed successfully.

The initial missing-libpcap warning was resolved after Npcap installation.

## Live checks after Npcap installation

- Interface enumeration succeeded, including the Npcap loopback device.
- Captured a real UDP datagram sent by a local socket to 127.0.0.1:9999.
- Verified source/destination 127.0.0.1, destination port 9999, and exact hex decoding to `CODEALPHA_IDS_TEST`.
- Final positive integration run packet timestamp: 2026-12-01T11:24:44.599147+00:00 (17:24:44 Asia/Dhaka).
- Separate benign run captured the exact `ordinary lab message` payload.
- A one-second capture on unused loopback UDP port 9998 returned zero packets and exited successfully.
- Copied source without Git metadata, caches, captures or existing environments; installed declared dependencies in a fresh virtual environment; all six tests and the generated offline replay passed there.

These are controlled local checks, not claims of broader network throughput or wireless monitor-mode compatibility.

## Remaining before submission

- Verify manual Ctrl+C behavior.
- Capture screenshots and record the demonstration.

Live evidence above is separate from the synthetic offline fixture. IDS integration evidence is recorded in the separate NetworkIDS repository.
