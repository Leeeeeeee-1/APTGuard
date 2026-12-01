# -*- coding: utf-8 -*-
"""Lightweight GeoIP via sorted-range binary search (no per-IP linear scan).

Ships with a tiny built-in IPv4 table. Users may supply geoip_ranges.json:
    [["1.0.1.0", "1.0.3.255", "CN"], ...]
IPv6 is NOT classified by IPv4 data -> always returns "unknown".
"""
import bisect
import ipaddress
import json
import os

from . import util

# Minimal built-in demo table (start_int, end_int, country).
_BUILTIN = [
    ("1.0.1.0", "1.0.3.255", "CN"),
    ("8.8.8.0", "8.8.8.255", "US"),
    ("203.0.113.0", "203.0.113.255", "US"),  # TEST-NET-3, treated as foreign for demo
    ("114.114.114.0", "114.114.114.255", "CN"),
    ("202.96.0.0", "202.108.255.255", "CN"),
]


_DOCUMENTATION = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def _in_documentation(addr):
    return any(addr in n for n in _DOCUMENTATION)


class GeoIP(object):
    def __init__(self, path=None, home_country="CN"):
        self.home_country = home_country
        self._starts = []     # sorted list of range start ints
        self._ends = []       # parallel end ints
        self._cc = []         # parallel country codes
        ranges = list(_BUILTIN)
        if path and os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                for row in data:
                    ranges.append((row[0], row[1], row[2]))
            except (ValueError, OSError, IndexError):
                pass
        self._build(ranges)

    def _build(self, ranges):
        norm = []
        for start, end, cc in ranges:
            try:
                s = int(ipaddress.ip_address(start))
                e = int(ipaddress.ip_address(end))
            except ValueError:
                continue
            if e < s:
                s, e = e, s
            norm.append((s, e, cc))
        norm.sort()
        self._starts = [r[0] for r in norm]
        self._ends = [r[1] for r in norm]
        self._cc = [r[2] for r in norm]

    def country(self, ip):
        """Return ISO country code or 'unknown'. IPv6 -> 'unknown' by design."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown"
        if addr.version != 4:
            return "unknown"
        # Not a place on the internet: private, loopback, link-local, multicast, unspecified. The
        # documentation ranges (203.0.113.0/24 ...) are NOT excluded: ipaddress calls them "not
        # global", but the built-in table lists TEST-NET-3 on purpose so the demo has a foreign host.
        if util.is_local_ip(ip) or addr.is_reserved and not _in_documentation(addr):
            return "unknown"
        n = int(addr)
        # rightmost range whose start <= n
        i = bisect.bisect_right(self._starts, n) - 1
        if 0 <= i < len(self._ends) and n <= self._ends[i]:
            return self._cc[i]
        return "unknown"

    def scope(self, ip):
        """'home', 'foreign', or 'unknown' relative to configured home country."""
        cc = self.country(ip)
        if cc == "unknown":
            return "unknown"
        return "home" if cc == self.home_country else "foreign"

    def is_foreign(self, ip):
        return self.scope(ip) == "foreign"
