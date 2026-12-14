"""
sniffer.py  (Phase 2 - live / pcap capture)
-------------------------------------------
Converts real network packets into VeilWatcher's event dict. Supports two
sources:
    - sniffing on a live interface (needs root/admin + Npcap/libpcap)
    - replaying/reading a saved .pcap file

scapy is imported LAZILY here (inside the functions), so that simulation mode
(the demo) also runs without scapy installed. scapy is only loaded when you
actually run live/pcap mode.

Parses all three of DNS / ICMP / HTTP, both directions (in/out).
"""


import ipaddress


def _import_scapy():
    try:
        from scapy.all import IP, ICMP, DNS, DNSQR, TCP, Raw, sniff, rdpcap  # noqa
        return {
            "IP": IP, "ICMP": ICMP, "DNS": DNS, "DNSQR": DNSQR,
            "TCP": TCP, "Raw": Raw, "sniff": sniff, "rdpcap": rdpcap,
        }
    except ImportError:
        raise SystemExit(
            "scapy is not installed. It is needed for live/pcap mode:\n"
            "    pip install scapy\n"
            "Or use simulation mode for the demo without scapy:\n"
            "    python main.py --mode sim"
        )


def _classify_direction(ip_src):
    """Heuristic: 'out' if source is a private/local IP (RFC 1918 / loopback), else 'in'."""
    try:
        return "out" if ipaddress.ip_address(ip_src).is_private else "in"
    except ValueError:
        return "in"


def packet_to_event(pkt, S):
    """
    Converts a scapy packet into an event dict. If the packet is not
    DNS/ICMP/HTTP it returns None (we skip those).
    """
    IP, ICMP, DNS, DNSQR, TCP, Raw = (
        S["IP"], S["ICMP"], S["DNS"], S["DNSQR"], S["TCP"], S["Raw"]
    )
    if IP not in pkt:
        return None

    ip = pkt[IP]
    ts = float(pkt.time) if hasattr(pkt, "time") else 0.0
    base = {
        "ts": ts, "src": ip.src, "dst": ip.dst,
        "direction": _classify_direction(ip.src), "label": None,
    }

    # ---- DNS ----
    if DNS in pkt and DNSQR in pkt and pkt[DNS].qd is not None:
        try:
            qname = pkt[DNSQR].qname.decode(errors="ignore").strip(".")
        except Exception:
            qname = str(pkt[DNSQR].qname).strip(".")
        base.update({"proto": "DNS", "payload": qname, "qname": qname,
                     "size": len(pkt)})
        return base

    # ---- ICMP ----
    if ICMP in pkt:
        data = b""
        if Raw in pkt:
            data = bytes(pkt[Raw].load)
        base.update({"proto": "ICMP",
                     "payload": data.decode("latin-1", errors="ignore"),
                     "size": len(pkt)})
        return base

    # ---- HTTP (plaintext, port 80) ----
    if TCP in pkt and (pkt[TCP].dport == 80 or pkt[TCP].sport == 80):
        data = b""
        if Raw in pkt:
            data = bytes(pkt[Raw].load)
        text = data.decode("latin-1", errors="ignore")
        if text:
            base.update({"proto": "HTTP", "payload": text[:512], "size": len(pkt)})
            return base

    return None


def read_pcap(path):
    """Read events from a saved .pcap (generator)."""
    S = _import_scapy()
    packets = S["rdpcap"](path)
    for pkt in packets:
        ev = packet_to_event(pkt, S)
        if ev is not None:
            yield ev


def live_capture(iface=None, count=0, on_event=None):
    """
    Live sniffing. iface = interface name (e.g. 'Wi-Fi' on Windows).
    The on_event(event) callback is called on every parsed packet.
    count=0 means run until Ctrl+C.
    NOTE: this needs root/administrator privileges.
    """
    S = _import_scapy()

    def _cb(pkt):
        ev = packet_to_event(pkt, S)
        if ev is not None and on_event is not None:
            on_event(ev)

    # capture only DNS(53), ICMP and HTTP(80) (BPF filter)
    bpf = "udp port 53 or icmp or tcp port 80"
    S["sniff"](iface=iface, filter=bpf, prn=_cb, store=False, count=count)
