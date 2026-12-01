# -*- coding: utf-8 -*-
"""Bidirectional flow aggregation from packets."""
from array import array

from . import util

EVICT_FRACTION = 0.05      # when the table is full, drop this share of the longest-idle flows


def canonical_key(proto, a_ip, a_port, b_ip, b_port):
    """Direction-independent 5-tuple key so both directions map to one flow."""
    end_a = (a_ip, a_port)
    end_b = (b_ip, b_port)
    lo, hi = sorted([end_a, end_b])
    return "%s|%s|%s|%s|%s" % (proto, lo[0], lo[1], hi[0], hi[1])


class Flow(object):
    __slots__ = ("key", "proto", "a_ip", "a_port", "b_ip", "b_port",
                 "packets", "bytes", "a_to_b_bytes", "b_to_a_bytes",
                 "syn", "fin", "rst", "psh", "first_ts", "last_ts",
                 "ts_a", "ts_b", "n_a", "n_b", "pid", "process")

    def __init__(self, key, proto, a_ip, a_port, b_ip, b_port):
        self.key = key
        self.proto = proto
        self.a_ip = a_ip
        self.a_port = a_port
        self.b_ip = b_ip
        self.b_port = b_port
        self.packets = 0
        self.bytes = 0
        self.a_to_b_bytes = 0
        self.b_to_a_bytes = 0
        self.syn = self.fin = self.rst = self.psh = 0
        self.first_ts = None
        self.last_ts = None
        # Timestamps of the packets seen in each direction, for beacon analysis. A fixed-size
        # array('d') ring (8 bytes per sample, not a 32-byte float object plus a pointer): with
        # 20000 flows x 400 samples that is 64 MB instead of ~250 MB. When full the oldest sample is
        # overwritten, so a long-lived flow is judged on its RECENT behaviour, not its handshake.
        self.ts_a = array("d")
        self.ts_b = array("d")
        self.n_a = 0
        self.n_b = 0
        self.pid = None
        self.process = None


class FlowTable(object):
    def __init__(self, max_flows=20000, max_ts_samples=200):
        self.flows = {}
        self.max_flows = max_flows
        self.max_ts = max_ts_samples
        self.dropped = 0         # packets of NEW flows ignored because the table could not make room
        self.evicted = 0         # idle flows removed to make room
        self.packets_seen = 0    # changes on every packet: lets a caller tell whether anything is new

    def add(self, proto, src_ip, src_port, dst_ip, dst_port, size, ts,
            syn=0, fin=0, rst=0, psh=0):
        self.packets_seen += 1
        key = canonical_key(proto, src_ip, src_port, dst_ip, dst_port)
        f = self.flows.get(key)
        if f is None:
            if len(self.flows) >= self.max_flows:
                # A full table used to ignore every NEW flow, so flooding it with junk connections
                # hid whatever the attacker did next (a C2 connection opened afterwards was never
                # seen). Make room by removing the flows that have been idle the longest instead.
                self._evict()
                if len(self.flows) >= self.max_flows:
                    self.dropped += 1
                    return None
            lo, hi = sorted([(src_ip, src_port), (dst_ip, dst_port)])
            f = Flow(key, proto, lo[0], lo[1], hi[0], hi[1])
            self.flows[key] = f
        f.packets += 1
        f.bytes += size
        f.syn += syn
        f.fin += fin
        f.rst += rst
        f.psh += psh
        if f.first_ts is None or ts < f.first_ts:
            f.first_ts = ts
        if f.last_ts is None or ts > f.last_ts:
            f.last_ts = ts
        # direction relative to endpoint A
        if (src_ip, src_port) == (f.a_ip, f.a_port):
            f.a_to_b_bytes += size
            if len(f.ts_a) < self.max_ts:
                f.ts_a.append(ts)
            elif self.max_ts:
                f.ts_a[f.n_a % self.max_ts] = ts
            f.n_a += 1
        else:
            f.b_to_a_bytes += size
            if len(f.ts_b) < self.max_ts:
                f.ts_b.append(ts)
            elif self.max_ts:
                f.ts_b[f.n_b % self.max_ts] = ts
            f.n_b += 1
        return f

    def _evict(self):
        """Remove the longest-idle flows (a fixed share of the table, so this is rare and cheap on average)."""
        n = max(1, int(self.max_flows * EVICT_FRACTION))
        victims = sorted(self.flows.values(), key=lambda f: f.last_ts if f.last_ts is not None else 0.0)[:n]
        for f in victims:
            del self.flows[f.key]
        self.evicted += len(victims)

    def set_process(self, local_ips, port_to_pid_proc):
        """Attribute flows to processes from a netstat sample.

        Only the LOCAL end of a flow may be looked up, by (protocol, port): a process that listens on
        445 must not be blamed for every SMB connection to someone else's port 445, and a TCP port
        must not be confused with the same number over UDP. Which end is local comes from
        `local_ips`; when that is unknown, the end on a private network is local only if the other
        end is not. `port_to_pid_proc` is {(proto, port): (pid, name)}; a plain {port: ...} mapping
        is still accepted and matches either protocol."""
        local_ips = set(local_ips or [])
        for f in self.flows.values():
            ends = ((f.a_ip, f.a_port, f.b_ip), (f.b_ip, f.b_port, f.a_ip))
            for ip, port, other in ends:
                if local_ips:
                    is_local = ip in local_ips
                else:
                    is_local = util.is_lan_ip(ip) and not util.is_lan_ip(other)
                if not is_local:
                    continue
                info = port_to_pid_proc.get((f.proto, port)) or port_to_pid_proc.get(port)
                if info:
                    f.pid, f.process = info
                    break

    def export(self, local_ips=None):
        local_ips = set(local_ips or [])
        out = []
        for f in self.flows.values():
            # choose local/remote orientation
            if f.a_ip in local_ips or (util.is_private_ip(f.a_ip) and not util.is_private_ip(f.b_ip)):
                local_ip, local_port = f.a_ip, f.a_port
                remote_ip, remote_port = f.b_ip, f.b_port
                bytes_out = f.a_to_b_bytes
            else:
                local_ip, local_port = f.b_ip, f.b_port
                remote_ip, remote_port = f.a_ip, f.a_port
                bytes_out = f.b_to_a_bytes
            out.append({
                "key": f.key, "proto": f.proto,
                "src_ip": f.a_ip, "src_port": f.a_port,
                "dst_ip": f.b_ip, "dst_port": f.b_port,
                "local_ip": local_ip, "local_port": local_port,
                "remote_ip": remote_ip, "remote_port": remote_port,
                "packets": f.packets, "bytes": f.bytes,
                "bytes_out": bytes_out,
                "bytes_in": f.bytes - bytes_out,
                "syn": f.syn, "fin": f.fin, "rst": f.rst, "psh": f.psh,
                "first_ts": f.first_ts, "last_ts": f.last_ts,
                "duration": (f.last_ts - f.first_ts) if (f.first_ts and f.last_ts) else 0,
                "pid": f.pid, "process": f.process,
                "ts_samples": sorted(list(f.ts_a) + list(f.ts_b)),
                "tags": [], "ioc": False,
            })
        return out
