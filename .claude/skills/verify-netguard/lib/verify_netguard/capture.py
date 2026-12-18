"""The device's external traffic, from tcpdump's text output, counted by role: the VPN server, the probe's destinations,
anything else.

Pure functions, so tests/capture_test.py runs them without a device. The addresses stay in the raw capture the harness
saves to the evidence (local only, like logs); what a check reports, and so what reaches report.md and pr-summary, is
counts per role, never an address.
"""
import ipaddress
import re
import socket

VPN_SERVER, PROBE, OTHER = "vpn server", "probe destination", "other"
ROLES = (VPN_SERVER, PROBE, OTHER)
# The emulator's own network (its gateway, DNS and host loopback): traffic inside it never leaves the machine.
EMULATOR_LAN = ("10.0.2.0/24",)
# `tcpdump -n -tt -r` prints "<time> IP <src>[.<port>] > <dst>[.<port>]: ..." (IP6 for IPv6); ARP and others are skipped.
PACKET = re.compile(r"\b(IP6?) (\S+) > (\S+): ")


def _address(field, v6):
    """The address in a tcpdump end: `10.0.2.16.443` or `10.0.2.16`; `2001:db8::1.443` or `2001:db8::1`."""
    candidates = [field, field.rpartition(".")[0]] if v6 else [".".join(field.split(".")[:4])]
    for candidate in candidates:
        try:
            return ipaddress.ip_address(candidate)
        except ValueError:
            pass
    return None


def endpoint_addresses(endpoint, resolve=socket.getaddrinfo):
    """The addresses of a WireGuard endpoint as the app logs it (`host:port`, `[v6]:port`, or a name with a port)."""
    host = endpoint.strip()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        return {ipaddress.ip_address(host)}
    except ValueError:
        pass
    try:
        return {ipaddress.ip_address(info[4][0]) for info in resolve(host, None)}
    except (OSError, ValueError):
        return set()


def _local_only(src, dst, lan):
    """Traffic that says nothing about where the device's traffic goes: inside the LAN, multicast (mDNS, IGMP, IPv6
    neighbour discovery), broadcast, link-local."""
    for end in (src, dst):
        if end.is_multicast or end.is_link_local or end.is_unspecified or str(end) == "255.255.255.255":
            return True
    return any(src in net for net in lan) and any(dst in net for net in lan)


class Traffic:
    """Packets per role in one capture. Holds no addresses, so anything printed from it is safe for a public PR."""

    def __init__(self, name):
        self.name = name
        self.counts = dict.fromkeys(ROLES, 0)
        self.ignored = 0
        self.servers = 0   # how many VPN server addresses the capture was classified with
        self.done = False

    def count(self, text, servers=(), probes=(), lan=EMULATOR_LAN):
        """Classifies tcpdump's text output: a packet with the VPN server at either end is the server's, else one with
        a probe destination at either end is the probe's, else other. LAN, multicast and link-local packets are left
        out."""
        servers = {ipaddress.ip_address(a) for a in servers}
        probes = {ipaddress.ip_address(a) for a in probes}
        nets = [ipaddress.ip_network(n) for n in lan]
        for line in text.splitlines():
            packet = PACKET.search(line)
            if not packet:
                continue
            v6 = packet.group(1) == "IP6"
            src, dst = _address(packet.group(2), v6), _address(packet.group(3), v6)
            if src is None or dst is None or _local_only(src, dst, nets):
                self.ignored += 1
                continue
            ends = {src, dst}
            self.counts[VPN_SERVER if ends & servers else PROBE if ends & probes else OTHER] += 1
        self.servers = len(servers)
        self.done = True
        return self

    def __getitem__(self, role):
        if not self.done:
            raise RuntimeError(f"capture {self.name} is still running: read it after its `with` block")
        return self.counts[role]

    def summary(self):
        return (", ".join(f"{role} {self[role]}" for role in ROLES) + " packets"
                + (f" ({self.ignored} LAN, multicast or link-local left out)" if self.ignored else ""))

    def as_dict(self):
        return {"name": self.name, **{role: self[role] for role in ROLES}, "ignored": self.ignored,
                "servers": self.servers}
