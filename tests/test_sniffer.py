import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from scapy.all import Ether, IP, Raw, TCP, wrpcap
from generate_demo import demo_packets
from sniffer import main, summarize


class SnifferTests(unittest.TestCase):
    def test_offline_protocol_filter_and_count(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.pcap"
            wrpcap(str(path), demo_packets())
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                status = main(["--read", str(path), "--protocol", "tcp", "--count", "1", "--json"])
            rows = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(status, 0)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source"], "192.0.2.10")
            self.assertEqual(rows[0]["destination_port"], 8080)
            self.assertEqual(rows[0]["protocol"], "TCP")

    def test_payload_is_opt_in_bounded_and_terminal_safe(self):
        packet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / IP(src="192.0.2.1", dst="192.0.2.2") / TCP() / Raw(b"\x1b[31msecret")
        self.assertEqual(summarize(packet)["payload_preview"], "")
        self.assertEqual(summarize(packet, 3)["payload_preview"], "1b 5b 33")

    def test_port_filter_excludes_other_protocols_and_ports(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "demo.pcap"
            wrpcap(str(path), demo_packets())
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--read", str(path), "--port", "443", "--json"]), 0)
            rows = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source"], "2001:db8::1")

    def test_ipv6_and_arp_addresses(self):
        packets = demo_packets()
        self.assertEqual(summarize(packets[3])["protocol"], "ARP")
        self.assertEqual(summarize(packets[4])["source"], "2001:db8::1")
        self.assertEqual(summarize(packets[4])["protocol"], "TCP")

    def test_unreadable_input_fails_without_completed_summary(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = main(["--read", "missing-file-for-test.pcap"])
        self.assertEqual(status, 1)
        self.assertNotIn("Processed", errors.getvalue())

    def test_empty_and_corrupt_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.pcap"
            for content in (b"", b"not a packet capture"):
                path.write_bytes(content)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(main(["--read", str(path)]), 1)


if __name__ == "__main__":
    unittest.main()
