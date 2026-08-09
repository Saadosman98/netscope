# NetScope

**A live network diagnostic console for network engineers.**

Most packet tools are written from a security analyst's point of view. This one is written from an operations point of view. It watches for the things that actually take enterprise networks down at 2am — a rogue DHCP server on an access VLAN, a duplicate IP, voice traffic that lost its QoS marking somewhere between the phone and the uplink, someone still telneting into a switch — and surfaces them live, while you are still on the call with the user who reported the problem.

Built with Scapy and Rich. Single file, no daemon, no agent, no collector. You SSH into a box, run it, and see the segment.

![demo](demo.png)

---

## Why this exists

I spend my days in Prisma SD-WAN, Cisco ISE, Meraki and Mist dashboards, and Panorama. Those tools are excellent at telling you what happened after the fact, across the whole estate. What they are not good at is the moment when you are standing in a closet with a laptop, someone says "the phones sound choppy in the east wing," and you need to know *right now* whether the RTP coming off that switch is marked EF or best-effort.

That is the gap NetScope fills. Every detection rule maps to a real outage class:

| Rule | What it catches | Why it matters |
|---|---|---|
| **Rogue DHCP** | DHCP OFFER/ACK from a server not on your approved list | The single most common cause of "half the floor can't get an IP" |
| **ARP conflict** | An IP whose MAC binding changes mid-session | Duplicate IP from a misconfigured static, or ARP spoofing |
| **QoS gap** | RTP media in the voice port range not marked EF | Voice quality complaints that trace back to a missing `mls qos trust` |
| **Cleartext protocol** | Telnet, FTP, TFTP, HTTP, SNMPv1/v2c, POP3, IMAP | Management credentials in the clear — a PCI finding waiting to happen |
| **Port sweep** | One source, SYNs to many distinct ports in a short window | Lateral movement, or a scanner nobody told you about |

Alongside the rules, it tracks what you would otherwise open three tools to see: top talkers, top conversations, protocol mix, DSCP distribution, VLANs observed, broadcast ratio, and L2 control-plane volume (STP, CDP, LLDP).

---

## Install

```bash
git clone https://github.com/Saadosman98/netscope.git
cd netscope
pip install -r requirements.txt
```

Python 3.10+. Live capture needs libpcap, which ships with macOS and is `sudo apt install libpcap-dev` on Debian/Ubuntu.

## Run

Preview the dashboard with synthetic traffic — no root, no real packets:

```bash
python3 netscope.py --demo --dhcp-server 10.42.10.1
```

Capture live on an interface:

```bash
sudo python3 netscope.py -i en0 --dhcp-server 10.1.1.1 --export session.csv
```

Narrow it with a BPF filter, the same syntax as tcpdump:

```bash
sudo python3 netscope.py -i eth0 -f "vlan or not port 22"
```

### Options

| Flag | Purpose |
|---|---|
| `-i, --iface` | Interface to capture on |
| `-f, --filter` | BPF capture filter, e.g. `not port 22` |
| `--dhcp-server IP` | Approved DHCP server (repeatable). Anything else triggers a rogue-DHCP alert |
| `--export PATH` | Write the session capture to CSV on exit |
| `--demo` | Synthetic traffic, no root required |
| `--duration N` | Auto-stop after N seconds |
| `--no-mask` | Show real addresses instead of masking them |
| `--fps` | Dashboard refresh rate, default 4 |

### Keys

`q` quit and export · `p` pause the stream · `m` toggle IP masking · `c` clear the watchlist

---

## Privacy masking

Every address is rendered as `10.42.xxx.xxx` by default. This exists because the first thing you do after finding something interesting is screenshot it into a ticket or a Teams channel, and the host portion of your internal addressing does not need to be in that screenshot. Masking is display-layer only — detection always runs against the real addresses, and `m` toggles it live when you need the full address to act on.

CSV exports inherit whatever masking state you are in when you quit, so an export taken during a demo stays sanitised.

---

## Architecture

The capture path and the render path never block each other. Scapy's sniffer runs on its own thread and hands frames into a shared analyzer guarded by a single lock; the render loop takes a consistent snapshot at 4 FPS and draws from that. A slow terminal cannot drop packets, and a burst of traffic cannot freeze the UI.
