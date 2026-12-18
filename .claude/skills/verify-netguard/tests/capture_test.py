"""Offline tests of the traffic capture's parser and classifier (lib/verify_netguard/capture.py): no device needed.

    python3 .claude/skills/verify-netguard/tests/capture_test.py

Not a proof: `prove` doesn't take it, and selftest runs it on the host before anything on the device. Addresses are
documentation ranges (RFC 5737, RFC 3849).
"""
import ipaddress
import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from verify_netguard.capture import OTHER, PROBE, VPN_SERVER, Traffic, endpoint_addresses  # noqa: E402

SERVER, SECOND_HOP, PROBED, ELSEWHERE = "203.0.113.5", "203.0.113.9", "198.51.100.7", "192.0.2.44"
DUMP = f"""\
1734530000.000001 IP 10.0.2.16.51820 > {SERVER}.443: UDP, length 148
1734530000.000002 IP {SERVER}.443 > 10.0.2.16.51820: UDP, length 92
1734530000.000003 IP 10.0.2.16.40001 > {SECOND_HOP}.51820: UDP, length 32
1734530000.000004 IP 10.0.2.16.43210 > {PROBED}.443: Flags [S], seq 1, win 65535, options [mss 1460], length 0
1734530000.000005 IP 10.0.2.16 > {ELSEWHERE}: ICMP echo request, id 1, seq 1, length 64
1734530000.000006 IP6 2001:db8::16.5353 > 2001:db8::99.443: Flags [S], seq 1, win 65535, length 0
1734530000.000007 IP 10.0.2.16.33333 > 10.0.2.3.53: 1+ A? example.com. (29)
1734530000.000008 IP 10.0.2.16 > 224.0.0.22: igmp v3 report, 1 group record(s)
1734530000.000009 IP 10.0.2.16.5353 > 224.0.0.251.5353: 0 [1q] PTR (QM)? _services._dns-sd._udp.local. (46)
1734530000.000010 IP6 fe80::1 > ff02::2: ICMP6, router solicitation, length 16
1734530000.000011 ARP, Request who-has 10.0.2.2 tell 10.0.2.16, length 28
"""
ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}\b", re.I)


class Classify(unittest.TestCase):
    def setUp(self):
        self.cap = Traffic("capture-1").count(DUMP, servers={SERVER, SECOND_HOP}, probes={PROBED})

    def test_counts_by_role(self):
        self.assertEqual(self.cap[VPN_SERVER], 3)
        self.assertEqual(self.cap[PROBE], 1)
        self.assertEqual(self.cap[OTHER], 2)   # the ICMP and the IPv6 connection
        self.assertEqual(self.cap.ignored, 4)  # LAN DNS, IGMP, mDNS, IPv6 router solicitation; ARP isn't IP

    def test_ipv6_ends(self):
        cap = Traffic("v6").count("1 IP6 2001:db8::16.5353 > 2001:db8::99.443: Flags [S]\n", probes={"2001:db8::99"})
        self.assertEqual(cap[PROBE], 1)

    def test_lan_is_configurable(self):
        cap = Traffic("lan").count(DUMP, servers={SERVER}, probes={PROBED}, lan=())
        self.assertEqual(cap.ignored, 3)   # the LAN DNS lookup is now "other"
        self.assertEqual(cap[OTHER], 4)    # with the second hop, not passed this time

    def test_reports_no_addresses(self):
        for text in (self.cap.summary(), json.dumps(self.cap.as_dict())):
            self.assertEqual(ADDRESS.findall(text), [], text)
            for address in (SERVER, SECOND_HOP, PROBED, ELSEWHERE, "10.0.2", "2001:db8"):
                self.assertNotIn(address, text)

    def test_not_readable_while_running(self):
        with self.assertRaises(RuntimeError):
            Traffic("running")[VPN_SERVER]


class Endpoints(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(endpoint_addresses(f"{SERVER}:443"), {ipaddress.ip_address(SERVER)})
        self.assertEqual(endpoint_addresses("[2001:db8::5]:51820"), {ipaddress.ip_address("2001:db8::5")})
        self.assertEqual(endpoint_addresses(SERVER), {ipaddress.ip_address(SERVER)})

    def test_names_resolve(self):
        resolve = lambda host, port: [(None, None, None, "", (SECOND_HOP, 0))] if host == "wg.example" else []
        self.assertEqual(endpoint_addresses("wg.example:443", resolve), {ipaddress.ip_address(SECOND_HOP)})


if __name__ == "__main__":
    unittest.main()
