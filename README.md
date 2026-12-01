# Basic Network Sniffer

Python/Scapy command-line tool for authorized live packet capture and offline PCAP analysis. Displays timestamps, source/destination IPs, TCP/UDP ports, protocols and packet sizes. Optional bounded payload previews are hexadecimal so packet bytes cannot inject terminal escape sequences.

## Status

Offline replay and live Windows loopback capture are verified using Scapy 2.8.0 and Npcap 1.90. Six tests pass. Screenshots, demo recording and final submission review remain.

## Setup

Python 3.10 or newer is required. From this repository in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Windows live capture also requires [Npcap](https://npcap.com/#download). Follow the [Scapy Windows installation instructions](https://scapy.readthedocs.io/en/stable/installation.html#windows) and use appropriate capture permissions. Offline PCAP processing does not require the driver.

## Offline demo (no network traffic sent)

```powershell
.\.venv\Scripts\python.exe generate_demo.py output/demo.pcap
.\.venv\Scripts\python.exe sniffer.py --read output/demo.pcap --payload-bytes 16
.\.venv\Scripts\python.exe sniffer.py --read output/demo.pcap --protocol tcp --json
```

The generator writes five synthetic packets (IPv4 TCP, UDP, ICMP, ARP and IPv6 TCP) using documentation addresses and fixed timestamps. It refuses to overwrite an existing output file. PCAPs are excluded from Git; recreate the demo with the generator.

## Live capture

```powershell
.\.venv\Scripts\python.exe sniffer.py --list-interfaces
.\.venv\Scripts\python.exe sniffer.py --interface "INTERFACE_FROM_LIST" --count 20 --timeout 30
```

Select a lab interface you control. The default capture is bounded to 100 matching packets or 30 seconds, whichever occurs first. Payloads are hidden unless `--payload-bytes` is supplied. `--port` selects TCP/UDP source or destination ports. Protocol/port filters apply in Python, not as kernel-level capture filters. Packets are not retained in memory or saved by the live command. JSON packet records go to stdout; readiness, totals and errors go to stderr.

For a reproducible Windows localhost demonstration, start this command, wait for `Live capture ready.`, then run the sender in a second terminal:

```powershell
.\.venv\Scripts\python.exe sniffer.py --interface '\Device\NPF_Loopback' --protocol udp --port 9999 --count 1 --timeout 30 --payload-bytes 32 --json
```

```powershell
python -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'CODEALPHA_IDS_TEST',('127.0.0.1',9999)); s.close()"
```

Expected: a UDP packet from 127.0.0.1 to 127.0.0.1:9999 containing the test marker as hex, followed by a one-packet total.

## Verification

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Controlled live loopback endpoints/payload and a no-traffic timeout have passed. See VERIFICATION.md. Before submission, exercise manual Ctrl+C and record screenshots. Synthetic fixtures remain distinct from live evidence.

## Limitations

No TCP reassembly, TLS decryption, deep application parsing, intrusion detection, or packet-loss accounting. The ICMP filter currently covers IPv4 ICMP only. Payload previews display raw application bytes where Scapy exposes a Raw layer; decoded application layers may not have one. Live capture depends on the driver, interface, and operating-system permissions.
