#!/usr/bin/env python3
"""
NetScope - a live network diagnostic console for network engineers.

Passive traffic analyzer built on Scapy + Rich. Where most packet tools are
written from a security-analyst point of view, this one is written from an
operations point of view: it watches for the things that actually break
enterprise networks - rogue DHCP servers, duplicate IPs and ARP flips,
voice traffic losing its QoS marking, cleartext management protocols, and
broadcast storms - and surfaces them live while you are still on the call
with the user who reported the problem.

Run only on networks you own or are explicitly authorised to monitor.

Author: Saad Osman
License: MIT
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import select
import signal
import sys
import termios
import threading
import time
import tty
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime

from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

# --------------------------------------------------------------------------
# Reference data
# --------------------------------------------------------------------------

PORT_SERVICES = {
    20: "FTP-Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    49: "TACACS+", 53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client",
    69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 135: "MS-RPC",
    137: "NetBIOS-NS", 139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP",
    162: "SNMP-Trap", 179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    465: "SMTPS", 500: "IKE/IPSec", 514: "Syslog", 520: "RIP",
    546: "DHCPv6", 547: "DHCPv6", 587: "SMTP-Sub", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1645: "RADIUS", 1646: "RADIUS",
    1701: "L2TP", 1723: "PPTP", 1812: "RADIUS-Auth", 1813: "RADIUS-Acct",
    1985: "HSRP", 3128: "Proxy", 3389: "RDP", 4500: "IPSec-NAT-T",
    5060: "SIP", 5061: "SIP-TLS", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}

# Protocols that carry credentials or config in the clear.
CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 80: "HTTP",
                   110: "POP3", 143: "IMAP", 161: "SNMP"}

IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE",
                50: "ESP", 51: "AH", 88: "EIGRP", 89: "OSPF", 103: "PIM",
                112: "VRRP"}

# Well-known L2 control-plane destinations.
L2_CONTROL = {
    "01:80:c2:00:00:00": "STP/BPDU",
    "01:80:c2:00:00:0e": "LLDP",
    "01:00:0c:cc:cc:cc": "CDP/VTP/DTP",
    "01:00:0c:cc:cc:cd": "PVST+",
    "ff:ff:ff:ff:ff:ff": "Broadcast",
}

DSCP_NAMES = {0: "BE (default)", 8: "CS1", 10: "AF11", 16: "CS2", 18: "AF21",
              24: "CS3", 26: "AF31", 32: "CS4", 34: "AF41", 40: "CS5",
              46: "EF (voice)", 48: "CS6", 56: "CS7"}

RTP_RANGE = (16384, 32767)   # Cisco default RTP media range

SEV_STYLE = {"CRIT": "bold white on red3", "WARN": "bold black on orange3",
             "INFO": "bold black on steel_blue1"}


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class Frame:
    ts: float
    src: str
    dst: str
    proto: str
    service: str
    size: int
    dscp: int = 0
    vlan: int | None = None
    sport: int = 0
    dport: int = 0
    flags: str = ""


@dataclass
class Alert:
    ts: float
    severity: str
    rule: str
    detail: str
    count: int = 1


@dataclass
class HostState:
    packets: int = 0
    bytes: int = 0
    first_seen: float = field(default_factory=time.time)


# --------------------------------------------------------------------------
# Privacy masking
# --------------------------------------------------------------------------

def mask_ip(ip: str) -> str:
    """Obfuscate the host portion so captures are safe to screenshot."""
    if ":" in ip:                       # IPv6
        head = ip.split(":")[:2]
        return ":".join(head) + ":xxxx::xxxx"
    parts = ip.split(".")
    if len(parts) != 4:
        return ip
    return f"{parts[0]}.{parts[1]}.xxx.xxx"


def mask_mac(mac: str) -> str:
    parts = mac.split(":")
    if len(parts) != 6:
        return mac
    return ":".join(parts[:3] + ["xx", "xx", "xx"])


# --------------------------------------------------------------------------
# Detection engine
# --------------------------------------------------------------------------

class Detector:
    """Operations-focused anomaly rules. Every rule maps to a real outage
    class an enterprise network engineer gets paged for."""

    def __init__(self, trusted_dhcp: set[str], scan_threshold: int = 12,
                 window: float = 10.0):
        self.trusted_dhcp = trusted_dhcp
        self.scan_threshold = scan_threshold
        self.window = window
        self.arp_table: dict[str, str] = {}          # ip -> mac
        self.syn_targets: dict[str, deque] = defaultdict(deque)
        self.seen_dhcp_servers: set[str] = set()
        self.fired: dict[str, Alert] = {}

    # -- helpers ----------------------------------------------------------
    def _fire(self, key: str, sev: str, rule: str, detail: str,
              out: list[Alert]) -> None:
        existing = self.fired.get(key)
        if existing:
            existing.count += 1
            existing.ts = time.time()
            return
        alert = Alert(time.time(), sev, rule, detail)
        self.fired[key] = alert
        out.append(alert)

    # -- rules ------------------------------------------------------------
    def inspect(self, f: Frame, raw) -> list[Alert]:
        out: list[Alert] = []

        # 1. Rogue DHCP server - offers from an unapproved address.
        if f.sport == 67 and f.src not in ("0.0.0.0",):
            self.seen_dhcp_servers.add(f.src)
            if self.trusted_dhcp and f.src not in self.trusted_dhcp:
                self._fire(f"dhcp:{f.src}", "CRIT", "Rogue DHCP",
                           f"DHCP server response from {f.src}, not in the "
                           f"approved server list", out)

        # 2. ARP binding change - duplicate IP or ARP spoofing.
        arp = getattr(raw, "arp_pair", None)
        if arp:
            ip, mac = arp
            known = self.arp_table.get(ip)
            if known and known != mac:
                self._fire(f"arp:{ip}", "CRIT", "ARP conflict",
                           f"{ip} moved from {known} to {mac} - duplicate IP "
                           f"or ARP spoof", out)
            self.arp_table[ip] = mac

        # 3. Voice media without EF marking - QoS policy gap.
        if f.proto == "UDP" and RTP_RANGE[0] <= f.dport <= RTP_RANGE[1]:
            if f.dscp != 46:
                self._fire(f"qos:{f.src}", "WARN", "QoS gap",
                           f"RTP media from {f.src} marked "
                           f"{DSCP_NAMES.get(f.dscp, f'DSCP {f.dscp}')} "
                           f"instead of EF - voice will not be prioritised",
                           out)

        # 4. Cleartext management or credential protocol.
        if f.dport in CLEARTEXT_PORTS:
            name = CLEARTEXT_PORTS[f.dport]
            self._fire(f"clear:{name}:{f.dst}", "WARN", "Cleartext protocol",
                       f"{name} to {f.dst} - credentials and config visible "
                       f"on the wire", out)

        # 5. TCP SYN sweep - one source, many destination ports.
        if f.proto == "TCP" and f.flags == "S":
            q = self.syn_targets[f.src]
            q.append((time.time(), f.dport))
            cutoff = time.time() - self.window
            while q and q[0][0] < cutoff:
                q.popleft()
            distinct = {p for _, p in q}
            if len(distinct) >= self.scan_threshold:
                self._fire(f"scan:{f.src}", "CRIT", "Port sweep",
                           f"{f.src} opened SYNs to {len(distinct)} distinct "
                           f"ports in {int(self.window)}s", out)

        return out


# --------------------------------------------------------------------------
# Analyzer core
# --------------------------------------------------------------------------

class Analyzer:
    def __init__(self, detector: Detector, stream_depth: int = 500,
                 mask: bool = True):
        self.lock = threading.Lock()
        self.detector = detector
        self.mask = mask
        self.stream: deque[Frame] = deque(maxlen=stream_depth)
        self.session: list[Frame] = []
        self.alerts: deque[Alert] = deque(maxlen=60)
        self.hosts: dict[str, HostState] = defaultdict(HostState)
        self.conversations: Counter = Counter()
        self.protocols: Counter = Counter()
        self.dscp_mix: Counter = Counter()
        self.services: Counter = Counter()
        self.vlans: Counter = Counter()
        self.total_packets = 0
        self.total_bytes = 0
        self.broadcast = 0
        self.l2_control = 0
        self.start = time.time()
        self._rate_window: deque[float] = deque(maxlen=400)
        self.paused = False

    # -- ingestion --------------------------------------------------------
    def ingest(self, f: Frame, raw=None) -> None:
        with self.lock:
            self.total_packets += 1
            self.total_bytes += f.size
            self._rate_window.append(f.ts)
            self.stream.append(f)
            self.session.append(f)
            self.protocols[f.proto] += 1
            self.services[f.service] += 1
            self.dscp_mix[f.dscp] += 1
            if f.vlan is not None:
                self.vlans[f.vlan] += 1
            if f.dst == "ff:ff:ff:ff:ff:ff" or f.dst.endswith(".255"):
                self.broadcast += 1
            if f.service in L2_CONTROL.values():
                self.l2_control += 1

            h = self.hosts[f.src]
            h.packets += 1
            h.bytes += f.size
            if f.src != f.dst:
                self.conversations[(f.src, f.dst)] += f.size

            for a in self.detector.inspect(f, raw):
                self.alerts.appendleft(a)

    # -- derived metrics --------------------------------------------------
    def velocity(self) -> float:
        now = time.time()
        recent = [t for t in self._rate_window if now - t <= 2.0]
        return len(recent) / 2.0

    def uptime(self) -> float:
        return time.time() - self.start

    def snapshot(self):
        with self.lock:
            return (list(self.stream)[-20:], dict(self.hosts),
                    self.conversations.most_common(5),
                    dict(self.protocols), dict(self.dscp_mix),
                    list(self.alerts)[:6], self.total_packets,
                    self.total_bytes, self.broadcast, self.l2_control,
                    dict(self.vlans))


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

class Dashboard:
    def __init__(self, an: Analyzer, iface: str, mode: str):
        self.an = an
        self.iface = iface
        self.mode = mode

    def _ip(self, v: str) -> str:
        return mask_ip(v) if self.an.mask else v

    def header(self) -> Panel:
        up = int(self.an.uptime())
        mask_state = "ON" if self.an.mask else "OFF"
        left = Text.assemble(
            ("NetScope ", "bold cyan"),
            ("| Live Network Diagnostic Console", "dim"),
        )
        right = Text.assemble(
            (f"iface {self.iface}", "bold"), ("  ·  ", "dim"),
            (f"{self.mode}", "yellow"), ("  ·  ", "dim"),
            (f"mask {mask_state}", "green" if self.an.mask else "red"),
            ("  ·  ", "dim"),
            (f"{up // 60:02d}:{up % 60:02d}", "bold"),
        )
        grid = Table.grid(expand=True)
        grid.add_column(justify="left")
        grid.add_column(justify="right")
        grid.add_row(left, right)
        return Panel(grid, style="cyan", padding=(0, 1))

    def stream_panel(self, frames) -> Panel:
        t = Table(expand=True, box=None, pad_edge=False, show_edge=False)
        t.add_column("Time", style="dim", width=8, no_wrap=True)
        t.add_column("Source", width=22, no_wrap=True)
        t.add_column("Destination", width=22, no_wrap=True)
        t.add_column("VLAN", width=5, justify="right")
        t.add_column("Proto", width=6)
        t.add_column("Service", width=14, no_wrap=True)
        t.add_column("DSCP", width=12, no_wrap=True)
        t.add_column("Size", width=8, justify="right")

        for f in frames:
            style = ""
            if f.dport in CLEARTEXT_PORTS:
                style = "orange3"
            elif f.service in ("DHCP-Server", "DHCP-Client"):
                style = "magenta"
            elif f.service in L2_CONTROL.values():
                style = "cyan"
            elif f.dscp == 46:
                style = "green"
            t.add_row(
                datetime.fromtimestamp(f.ts).strftime("%H:%M:%S"),
                self._ip(f.src), self._ip(f.dst),
                str(f.vlan) if f.vlan is not None else "-",
                f.proto, f.service,
                DSCP_NAMES.get(f.dscp, f"DSCP {f.dscp}"),
                f"{f.size} B", style=style,
            )
        title = "Live Packet Stream" + ("  [PAUSED]" if self.an.paused else "")
        return Panel(t, title=title, border_style="blue", padding=(0, 1))

    def talkers_panel(self, hosts) -> Panel:
        top = sorted(hosts.items(), key=lambda kv: kv[1].bytes,
                     reverse=True)[:8]
        peak = max((h.bytes for _, h in top), default=1) or 1
        t = Table(expand=True, box=None, pad_edge=False, show_edge=False)
        t.add_column("Host", width=20, no_wrap=True)
        t.add_column("Pkts", justify="right", width=7)
        t.add_column("Data", justify="right", width=9)
        t.add_column("Share", width=14)
        for ip, h in top:
            filled = int((h.bytes / peak) * 12)
            bar = Text("█" * filled + "░" * (12 - filled), style="cyan")
            t.add_row(self._ip(ip), str(h.packets),
                      self._fmt_bytes(h.bytes), bar)
        return Panel(t, title="Top Talkers", border_style="blue",
                     padding=(0, 1))

    def convo_panel(self, convos) -> Panel:
        t = Table(expand=True, box=None, pad_edge=False, show_edge=False)
        t.add_column("Conversation", no_wrap=True)
        t.add_column("Volume", justify="right", width=10)
        for (a, b), vol in convos:
            t.add_row(f"{self._ip(a)} → {self._ip(b)}", self._fmt_bytes(vol))
        if not convos:
            t.add_row("waiting for flows…", "")
        return Panel(t, title="Top Conversations", border_style="blue",
                     padding=(0, 1))

    def telemetry_panel(self, protos, dscp, total, tbytes, bcast, l2,
                        hosts, vlans) -> Panel:
        vel = self.an.velocity()
        mix = ", ".join(f"{k} {v * 100 // max(total, 1)}%"
                        for k, v in sorted(protos.items(),
                                           key=lambda kv: -kv[1])[:4])
        ef = dscp.get(46, 0)
        rows = [
            ("Rate", f"{vel:.0f} pkt/s"),
            ("Packets", f"{total:,}"),
            ("Volume", self._fmt_bytes(tbytes)),
            ("Hosts", str(len(hosts))),
            ("Avg size", f"{tbytes // max(total, 1)} B"),
            ("Protocols", mix or "-"),
            ("EF/voice", f"{ef} ({ef * 100 // max(total, 1)}%)"),
            ("Bcast", f"{bcast} ({bcast * 100 // max(total, 1)}%)"),
            ("L2 ctrl", str(l2)),
            ("VLANs", ", ".join(str(v) for v in sorted(vlans)) or "-"),
        ]
        t = Table(expand=True, box=None, pad_edge=False, show_edge=False)
        t.add_column("Metric", style="dim", width=9, no_wrap=True)
        t.add_column("Value", overflow="fold")
        for k, v in rows:
            t.add_row(k, v)
        return Panel(t, title="Telemetry", border_style="blue",
                     padding=(0, 1))

    def alerts_panel(self, alerts) -> Panel:
        if not alerts:
            inner = Align.center(
                Text("no anomalies detected", style="dim green"),
                vertical="middle")
            return Panel(inner, title="Watchlist", border_style="green",
                         padding=(0, 1))
        blocks = []
        for a in alerts:
            tag = Text(f" {a.severity} ", style=SEV_STYLE[a.severity])
            when = datetime.fromtimestamp(a.ts).strftime("%H:%M:%S")
            head = Text.assemble(tag, ("  ", ""), (a.rule, "bold"),
                                 (f"  ×{a.count}" if a.count > 1 else "",
                                  "dim"), (f"   {when}", "dim"))
            blocks.append(Group(head, Text(f"   {a.detail}", style="dim")))
        border = "red3" if any(a.severity == "CRIT" for a in alerts) \
            else "orange3"
        return Panel(Group(*blocks), title="Watchlist", border_style=border,
                     padding=(0, 1))

    def footer(self) -> Panel:
        keys = Text.assemble(
            ("  q ", "bold cyan"), ("quit & export   ", "dim"),
            ("p ", "bold cyan"), ("pause stream   ", "dim"),
            ("m ", "bold cyan"), ("toggle IP masking   ", "dim"),
            ("c ", "bold cyan"), ("clear watchlist", "dim"),
        )
        return Panel(keys, border_style="grey37", padding=(0, 1))

    @staticmethod
    def _fmt_bytes(n: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024:
                return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
            n /= 1024
        return f"{n:.1f} TB"

    def render(self) -> Layout:
        (frames, hosts, convos, protos, dscp, alerts, total, tbytes,
         bcast, l2, vlans) = self.an.snapshot()

        root = Layout()
        root.split_column(
            Layout(self.header(), name="head", size=3),
            Layout(name="body"),
            Layout(self.footer(), name="foot", size=3),
        )
        root["body"].split_column(
            Layout(self.stream_panel(frames), name="stream", ratio=3),
            Layout(name="lower", ratio=2),
        )
        root["body"]["lower"].split_row(
            Layout(name="left", ratio=2),
            Layout(self.telemetry_panel(protos, dscp, total, tbytes, bcast,
                                        l2, hosts, vlans),
                   name="telemetry", ratio=1),
            Layout(self.alerts_panel(alerts), name="alerts", ratio=2),
        )
        root["body"]["lower"]["left"].split_column(
            Layout(self.talkers_panel(hosts), ratio=1),
            Layout(self.convo_panel(convos), ratio=1),
        )
        return root


# --------------------------------------------------------------------------
# Capture sources
# --------------------------------------------------------------------------

class _RawShim:
    """Carries side-channel data (ARP bindings) to the detector."""
    def __init__(self, arp_pair=None):
        self.arp_pair = arp_pair


def parse_packet(pkt) -> tuple[Frame, _RawShim] | None:
    """Translate a Scapy packet into our Frame model."""
    from scapy.layers.l2 import ARP, Dot1Q, Ether
    from scapy.layers.inet import IP, TCP, UDP

    size = len(pkt)
    vlan = pkt[Dot1Q].vlan if pkt.haslayer(Dot1Q) else None
    arp_pair = None

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        if a.op in (1, 2):
            arp_pair = (a.psrc, a.hwsrc)
        return (Frame(time.time(), a.psrc, a.pdst, "ARP", "ARP", size,
                      vlan=vlan), _RawShim(arp_pair))

    if pkt.haslayer(IP):
        ip = pkt[IP]
        dscp = ip.tos >> 2
        proto = IP_PROTOCOLS.get(ip.proto, f"IP/{ip.proto}")
        sport = dport = 0
        flags = ""
        if pkt.haslayer(TCP):
            sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
        service = (PORT_SERVICES.get(dport) or PORT_SERVICES.get(sport)
                   or (f"port {dport}" if dport else proto))
        return (Frame(time.time(), ip.src, ip.dst, proto, service, size,
                      dscp=dscp, vlan=vlan, sport=sport, dport=dport,
                      flags=flags), _RawShim(arp_pair))

    if pkt.haslayer(Ether):
        dst = pkt[Ether].dst.lower()
        label = L2_CONTROL.get(dst)
        if label:
            return (Frame(time.time(), pkt[Ether].src, dst, "L2", label,
                          size, vlan=vlan), _RawShim())
    return None


def live_capture(an: Analyzer, iface: str | None, bpf: str | None,
                 stop: threading.Event) -> None:
    from scapy.sendrecv import sniff

    def handle(pkt):
        parsed = parse_packet(pkt)
        if parsed and not an.paused:
            an.ingest(*parsed)

    sniff(iface=iface, filter=bpf, prn=handle, store=False,
          stop_filter=lambda _: stop.is_set())


def demo_capture(an: Analyzer, stop: threading.Event) -> None:
    """Synthetic traffic so the dashboard can be demoed and recorded without
    root and without exposing a real network."""
    lan = [f"10.42.10.{n}" for n in (11, 12, 15, 22, 31, 40, 55)]
    wan = ["142.251.46.174", "17.57.144.12", "104.18.32.7", "8.8.8.8"]
    gw, dhcp_ok, rogue = "10.42.10.1", "10.42.10.1", "10.42.10.99"
    phones = ["10.42.20.31", "10.42.20.32"]
    tick = 0

    while not stop.is_set():
        tick += 1
        for _ in range(random.randint(4, 11)):
            r = random.random()
            if r < 0.42:                                   # normal web
                f = Frame(time.time(), random.choice(lan),
                          random.choice(wan), "TCP", "HTTPS", 
                          random.choice([66, 78, 154, 512, 1418]),
                          dscp=0, vlan=10, dport=443, flags="PA")
            elif r < 0.55:                                 # DNS
                f = Frame(time.time(), random.choice(lan), gw, "UDP", "DNS",
                          random.randint(70, 180), vlan=10, dport=53)
            elif r < 0.70:                                 # voice, EF marked
                f = Frame(time.time(), random.choice(phones),
                          random.choice(phones), "UDP", "RTP media", 214,
                          dscp=46, vlan=20,
                          dport=random.randint(*RTP_RANGE))
            elif r < 0.76:                                 # L2 control plane
                lbl, dst = random.choice([("STP/BPDU", "01:80:c2:00:00:00"),
                                          ("CDP/VTP/DTP", "01:00:0c:cc:cc:cc"),
                                          ("LLDP", "01:80:c2:00:00:0e")])
                f = Frame(time.time(), "00:1a:2b:3c:4d:5e", dst, "L2", lbl,
                          random.randint(60, 130), vlan=1)
            elif r < 0.82:                                 # AAA to ISE
                f = Frame(time.time(), gw, "10.42.5.20", "UDP", "RADIUS-Auth",
                          random.randint(120, 340), dscp=48, vlan=5,
                          dport=1812)
            else:                                          # routing protocol
                f = Frame(time.time(), gw, "224.0.0.5", "OSPF", "OSPF",
                          random.randint(64, 120), dscp=48, vlan=1)
            an.ingest(f, _RawShim())

        # Seeded fault conditions so the watchlist demonstrates real rules.
        if tick == 6:
            an.ingest(Frame(time.time(), dhcp_ok, "255.255.255.255", "UDP",
                            "DHCP-Server", 342, vlan=10, sport=67, dport=68),
                      _RawShim())
        if tick == 12:      # rogue DHCP appears on the access VLAN
            an.ingest(Frame(time.time(), rogue, "255.255.255.255", "UDP",
                            "DHCP-Server", 342, vlan=10, sport=67, dport=68),
                      _RawShim())
        if tick == 16:      # someone telnets to a switch
            an.ingest(Frame(time.time(), "10.42.10.22", "10.42.1.2", "TCP",
                            "Telnet", 88, vlan=10, dport=23, flags="PA"),
                      _RawShim())
        if tick == 20:      # phone comes up on a port with no QoS trust
            an.ingest(Frame(time.time(), "10.42.20.33", phones[0], "UDP",
                            "RTP media", 214, dscp=0, vlan=20,
                            dport=20004), _RawShim())
        if tick == 24:      # gateway IP flips MAC - duplicate IP / spoof
            an.ingest(Frame(time.time(), gw, "10.42.10.255", "ARP", "ARP",
                            60, vlan=10), _RawShim((gw, "00:de:ad:be:ef:01")))
            an.ingest(Frame(time.time(), gw, "10.42.10.255", "ARP", "ARP",
                            60, vlan=10), _RawShim((gw, "00:11:22:33:44:55")))
        if tick == 30:      # port sweep from a compromised host
            for port in range(20, 42):
                an.ingest(Frame(time.time(), "10.42.10.55", "10.42.1.2",
                                "TCP", f"port {port}", 60, vlan=10,
                                dport=port, flags="S"), _RawShim())
        time.sleep(0.5)


# --------------------------------------------------------------------------
# Keyboard handling
# --------------------------------------------------------------------------

class KeyListener(threading.Thread):
    def __init__(self, an: Analyzer, stop: threading.Event):
        super().__init__(daemon=True)
        self.an, self.stop = an, stop

    def run(self):
        if not sys.stdin.isatty():
            return
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            while not self.stop.is_set():
                if select.select([sys.stdin], [], [], 0.2)[0]:
                    ch = sys.stdin.read(1).lower()
                    if ch == "q":
                        self.stop.set()
                    elif ch == "p":
                        self.an.paused = not self.an.paused
                    elif ch == "m":
                        self.an.mask = not self.an.mask
                    elif ch == "c":
                        with self.an.lock:
                            self.an.alerts.clear()
                            self.an.detector.fired.clear()
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)


# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------

def export_session(an: Analyzer, path: str, masked: bool) -> int:
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["date", "time", "source", "destination", "vlan",
                    "protocol", "service", "dscp", "size_bytes"])
        for f in an.session:
            dt = datetime.fromtimestamp(f.ts)
            src = mask_ip(f.src) if masked else f.src
            dst = mask_ip(f.dst) if masked else f.dst
            w.writerow([dt.strftime("%Y-%m-%d"), dt.strftime("%H:%M:%S"),
                        src, dst, f.vlan if f.vlan is not None else "",
                        f.proto, f.service,
                        DSCP_NAMES.get(f.dscp, f.dscp), f.size])
    return len(an.session)


def write_summary(an: Analyzer, console: Console) -> None:
    t = Table(title="Session Summary", box=None, pad_edge=False)
    t.add_column("Metric", style="dim")
    t.add_column("Value", style="bold")
    t.add_row("Duration", f"{int(an.uptime())} s")
    t.add_row("Packets", f"{an.total_packets:,}")
    t.add_row("Volume", Dashboard._fmt_bytes(an.total_bytes))
    t.add_row("Unique hosts", str(len(an.hosts)))
    t.add_row("Anomalies", str(len(an.detector.fired)))
    console.print()
    console.print(t)
    if an.detector.fired:
        console.print()
        for a in an.detector.fired.values():
            console.print(Text.assemble(
                (f" {a.severity} ", SEV_STYLE[a.severity]),
                ("  ", ""), (a.rule, "bold"), (f" — {a.detail}", "")))


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(
        description="NetScope - live network diagnostic console")
    ap.add_argument("-i", "--iface", help="interface to capture on")
    ap.add_argument("-f", "--filter", help="BPF capture filter, "
                    "e.g. 'not port 22'")
    ap.add_argument("--demo", action="store_true",
                    help="synthetic traffic, no root and no real capture")
    ap.add_argument("--duration", type=int, default=0,
                    help="auto-stop after N seconds (0 = run until q)")
    ap.add_argument("--no-mask", action="store_true",
                    help="show real addresses instead of masking them")
    ap.add_argument("--dhcp-server", action="append", default=[],
                    metavar="IP", help="approved DHCP server (repeatable); "
                    "any other server triggers a rogue-DHCP alert")
    ap.add_argument("--export", metavar="PATH",
                    help="write the session capture to CSV on exit")
    ap.add_argument("--fps", type=float, default=4.0,
                    help="dashboard refresh rate")
    args = ap.parse_args()

    console = Console()
    detector = Detector(trusted_dhcp=set(args.dhcp_server))
    an = Analyzer(detector, mask=not args.no_mask)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())

    if args.demo:
        iface, mode = "demo0", "SYNTHETIC DEMO"
        source = threading.Thread(target=demo_capture, args=(an, stop),
                                  daemon=True)
    else:
        if os.geteuid() != 0:
            console.print("[bold red]Live capture needs root.[/] Re-run with "
                          "sudo, or use --demo to preview the dashboard.")
            return 1
        iface, mode = args.iface or "default", "LIVE CAPTURE"
        source = threading.Thread(
            target=live_capture, args=(an, args.iface, args.filter, stop),
            daemon=True)

    source.start()
    KeyListener(an, stop).start()

    dash = Dashboard(an, iface, mode)
    deadline = time.time() + args.duration if args.duration else None

    with Live(dash.render(), console=console, screen=True,
              refresh_per_second=args.fps) as live:
        while not stop.is_set():
            live.update(dash.render())
            time.sleep(1 / args.fps)
            if deadline and time.time() >= deadline:
                stop.set()

    write_summary(an, console)
    if args.export:
        n = export_session(an, args.export, masked=an.mask)
        state = "masked" if an.mask else "unmasked"
        console.print(f"\n[green]✓[/] wrote {n:,} {state} records to "
                      f"[bold]{args.export}[/]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
