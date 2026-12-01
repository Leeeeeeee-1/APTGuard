# -*- coding: utf-8 -*-
"""Packet capture (live via Scapy AsyncSniffer) and offline pcap import."""
import socket
import subprocess
import sys
import threading
import time

from .flows import FlowTable
from .dns import DNSTable

try:
    from scapy.all import AsyncSniffer, PcapReader
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS
    SCAPY = True
except Exception:  # pragma: no cover - scapy optional at import stage
    SCAPY = False


class Capture(object):
    def __init__(self, cfg):
        self.cfg = cfg
        self.flows = FlowTable(cfg["capture"]["max_flows"], cfg["capture"]["max_ts_samples"])
        self.dns = DNSTable()
        self.local_ips = set()
        self._sniffer = None
        self._lock = threading.Lock()
        self._netstat_cache = {}
        self._netstat_at = 0.0
        self.errors = 0          # packets that could not be parsed (counted, never fatal)
        self.netstat_errors = 0  # netstat/tasklist runs that failed (the process column is then stale)
        self.pcap_truncated = False   # a pcap was cut short (packet limit or damaged tail)
        self.live_error = None   # why live capture is not running, if it is not

    # ----- packet processing (kept light; no heavy analysis in callback) -----
    def _process(self, pkt):
        try:
            ts = float(getattr(pkt, "time", 0)) or time.time()     # a packet without a time still counts
            if pkt.haslayer(IP):
                ipl = pkt[IP]
                src, dst, size = ipl.src, ipl.dst, len(pkt)
            elif pkt.haslayer(IPv6):
                ipl = pkt[IPv6]
                src, dst, size = ipl.src, ipl.dst, len(pkt)
            else:
                return
            proto, sport, dport = "OTHER", 0, 0
            syn = fin = rst = psh = 0
            if pkt.haslayer(TCP):
                t = pkt[TCP]
                proto, sport, dport = "TCP", int(t.sport), int(t.dport)
                flags = int(t.flags)
                syn = 1 if flags & 0x02 else 0
                fin = 1 if flags & 0x01 else 0
                rst = 1 if flags & 0x04 else 0
                psh = 1 if flags & 0x08 else 0
            elif pkt.haslayer(UDP):
                u = pkt[UDP]
                proto, sport, dport = "UDP", int(u.sport), int(u.dport)
            elif pkt.haslayer(ICMP):
                proto = "ICMP"
            with self._lock:
                self.flows.add(proto, src, sport, dst, dport, size, ts,
                               syn=syn, fin=fin, rst=rst, psh=psh)
                if pkt.haslayer(DNS):
                    self._process_dns(pkt[DNS])
        except Exception:
            # never let a malformed packet crash the sniffer
            self.errors += 1
            return

    def _process_dns(self, dns):
        try:
            if dns.qr == 0 and dns.qdcount > 0:  # query
                q = dns.qd
                if q is not None:
                    name = _decode(q.qname)
                    self.dns.add_query(name, int(getattr(q, "qtype", 0)))
            elif dns.qr == 1:  # response
                name = _decode(dns.qd.qname) if dns.qd else ""
                a, txt = [], []
                rr = dns.an
                for _ in range(int(dns.ancount or 0)):
                    if rr is None:
                        break
                    rtype = int(getattr(rr, "type", 0))
                    if rtype in (1, 28):
                        a.append(_decode(rr.rdata))
                    elif rtype == 16:
                        txt.append(_decode(rr.rdata))
                    rr = rr.payload
                self.dns.add_response(name, int(dns.rcode), a, txt)
        except Exception:
            self.errors += 1
            return

    # ----- live capture -----
    def start_live(self):
        if not SCAPY:
            sys.stderr.write("[APTGuard][WARN] scapy unavailable; live capture disabled\n")
            return False
        cap = self.cfg["capture"]
        try:
            sn = AsyncSniffer(iface=cap.get("iface"), filter=cap.get("bpf"),
                              prn=self._process, store=False)
            sn.start()
            deadline = time.time() + 2.0
            while time.time() < deadline:
                if sn.thread is not None and not sn.thread.is_alive():
                    break
                time.sleep(0.1)
            if sn.thread is None or not sn.thread.is_alive():
                raise RuntimeError(getattr(sn, "exception", None) or "the capture thread exited at once")
            self._sniffer = sn
            self.live_error = None
            self.local_ips |= discover_local_ips()
            return True
        except Exception as e:
            self.live_error = str(e)
            sys.stderr.write("[APTGuard][WARN] failed to start live capture: %s "
                             "(Windows: install Npcap and run as administrator)\n" % e)
            return False

    def stop_live(self):
        if self._sniffer:
            try:
                self._sniffer.stop()
            except Exception:
                pass
            self._sniffer = None

    # ----- offline pcap -----
    def load_pcap(self, path):
        if not SCAPY:
            raise RuntimeError("scapy unavailable; cannot read pcap")
        limit = self.cfg["capture"]["max_pcap_packets"]
        count = 0
        # open the file here: scapy leaves its own handle open when the file is not a capture
        with open(path, "rb") as fh, PcapReader(fh) as reader:
            try:
                for pkt in reader:
                    self._process(pkt)
                    count += 1
                    if count >= limit:
                        self.pcap_truncated = True
                        sys.stderr.write("[APTGuard][WARN] pcap packet limit %d reached\n" % limit)
                        break
            except Exception as e:
                if count == 0:
                    raise                      # not a capture at all
                self.pcap_truncated = True     # damaged or cut off: keep what was read, say so
                sys.stderr.write("[APTGuard][WARN] pcap ended early after %d packets: %s\n" % (count, e))
        return count

    # ----- netstat mapping ((protocol, port) -> pid/process), light sampling -----
    def sample_netstat(self, force=False):
        """Refresh the port -> process map. It runs `netstat` and `tasklist`, which takes a while, so
        it is repeated at most every `capture.netstat_interval` seconds (default 10) no matter how
        often the page asks."""
        if sys.platform != "win32":
            return {}
        interval = float(self.cfg.get("capture", {}).get("netstat_interval", 10))
        now = time.time()
        if not force and self._netstat_cache and now - self._netstat_at < interval:
            return self._netstat_cache
        mapping = {}
        try:
            out = subprocess.run(["netstat", "-ano"], capture_output=True, text=True,
                                 errors="replace", timeout=10).stdout
            pid_names = _ps_names()
            for line in out.splitlines():
                parts = line.split()
                # TCP lines have 5 columns, UDP lines 4 (no State): requiring 5 dropped every UDP port
                if len(parts) >= 4 and parts[0] in ("TCP", "UDP"):
                    local = parts[1]
                    pid = parts[-1]
                    if ":" in local and pid.isdigit():
                        port = int(local.rsplit(":", 1)[1])
                        mapping[(parts[0], port)] = (int(pid), pid_names.get(int(pid)))
        except Exception:
            self.netstat_errors += 1
            mapping = self._netstat_cache      # keep the last good answer; do not retry for a while
        self._netstat_cache, self._netstat_at = mapping, now
        with self._lock:
            self.flows.set_process(self.local_ips, mapping)
        return mapping

    def stats(self):
        """Counters that say how complete the picture is (shown by the API; see LIMITATIONS)."""
        with self._lock:
            return {"flows": len(self.flows.flows), "packets": self.flows.packets_seen,
                    "flows_dropped": self.flows.dropped, "flows_evicted": self.flows.evicted,
                    "dns_names": len(self.dns.query_count), "dns_dropped": self.dns.dropped,
                    "parse_errors": self.errors, "netstat_errors": self.netstat_errors,
                    "pcap_truncated": self.pcap_truncated, "live_error": self.live_error}

    def change_token(self):
        """Changes whenever a packet or DNS record was added."""
        return (self.flows.packets_seen, self.dns.version)

    def snapshot(self, geo=None):
        with self._lock:
            flows = self.flows.export(self.local_ips)
            dns_rows = self.dns.export(
                home_country_lookup=(geo.scope if geo else None))
        return flows, dns_rows


def _decode(v):
    """DNS data as text. A TXT record arrives as a LIST of byte strings: join them, instead of
    printing the list (which added `b'...'` noise and inflated the length the rules look at)."""
    if isinstance(v, (list, tuple)):
        return "".join(_decode(x) for x in v)
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace").rstrip(".")
    return str(v).rstrip(".")


def discover_local_ips():
    """This machine's own addresses, so the flow table knows which end of a flow is local. A UDP
    'connect' sends nothing; it only asks the OS which address it would use."""
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0].split("%")[0])
    except OSError:
        pass
    for probe, fam in (("203.0.113.1", socket.AF_INET), ("2001:db8::1", socket.AF_INET6)):
        try:
            sk = socket.socket(fam, socket.SOCK_DGRAM)
            try:
                sk.connect((probe, 9))
                ips.add(sk.getsockname()[0].split("%")[0])
            finally:
                sk.close()
        except OSError:
            pass
    return {i for i in ips if i and not i.startswith("127.") and i != "::1" and i != "0.0.0.0"}


def _ps_names():
    names = {}
    if sys.platform != "win32":
        return names
    try:
        out = subprocess.run(["tasklist", "/fo", "csv", "/nh"], capture_output=True,
                             text=True, errors="replace", timeout=10).stdout
        import csv
        import io
        for row in csv.reader(io.StringIO(out)):
            if len(row) >= 2 and row[1].isdigit():
                names[int(row[1])] = row[0]
    except Exception:
        pass
    return names
