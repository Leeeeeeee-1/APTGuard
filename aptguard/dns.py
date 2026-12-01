# -*- coding: utf-8 -*-
"""DNS extraction and relationship mapping. Queries and responses counted separately."""


MAX_TXT_PER_NAME = 20
MAX_TXT_LEN = 4096


class DNSTable(object):
    def __init__(self, max_names=200000):
        self.max_names = max_names   # distinct names kept; a flood of unique names must not eat all memory
        self.dropped = 0             # records for names beyond that
        self.version = 0             # changes on every record: lets a caller tell whether anything is new
        self.query_count = {}     # domain -> number of QUERIES (never responses)
        self.response_count = {}  # domain -> number of RESPONSES
        self.qtypes = {}          # domain -> set of query types
        self.rcodes = {}          # domain -> {rcode: n}
        self.domain_to_ips = {}   # domain -> set(ip)
        self.ip_to_domains = {}   # ip -> set(domain)
        self.txt = {}             # domain -> [txt...]
        self.nxdomain = {}        # domain -> count of NXDOMAIN
        self.max_len_label = {}   # domain -> longest label length seen

    def _room(self, name):
        if name in self.query_count or name in self.response_count or name in self.domain_to_ips:
            return True
        if len(self.query_count) + len(self.response_count) < self.max_names * 2:
            return True
        self.dropped += 1
        return False

    def add_query(self, name, qtype):
        if not name:
            return
        name = name.rstrip(".").lower()
        if not self._room(name):
            return
        self.version += 1
        self.query_count[name] = self.query_count.get(name, 0) + 1
        self.qtypes.setdefault(name, set()).add(qtype)
        longest = max((len(l) for l in name.split(".")), default=0)
        self.max_len_label[name] = max(self.max_len_label.get(name, 0), longest)

    def add_response(self, name, rcode, answers_a=None, answers_txt=None):
        if not name:
            return
        name = name.rstrip(".").lower()
        if not self._room(name):
            return
        self.version += 1
        self.response_count[name] = self.response_count.get(name, 0) + 1
        rc = self.rcodes.setdefault(name, {})
        rc[rcode] = rc.get(rcode, 0) + 1
        if rcode == 3:  # NXDOMAIN
            self.nxdomain[name] = self.nxdomain.get(name, 0) + 1
        for ip in (answers_a or []):
            self.domain_to_ips.setdefault(name, set()).add(ip)
            self.ip_to_domains.setdefault(ip, set()).add(name)
        for txt in (answers_txt or []):
            bucket = self.txt.setdefault(name, [])
            if len(bucket) < MAX_TXT_PER_NAME:
                bucket.append(txt[:MAX_TXT_LEN] if isinstance(txt, str) else txt)

    def add_http_host(self, host, ip):
        """Supplement mapping from HTTP Host header."""
        if not host:
            return
        host = host.rstrip(".").lower()
        if ip and self._room(host):
            self.version += 1
            self.domain_to_ips.setdefault(host, set()).add(ip)
            self.ip_to_domains.setdefault(ip, set()).add(host)

    def export(self, home_country_lookup=None):
        rows = []
        for name in sorted(set(self.query_count) | set(self.response_count)):
            ips = sorted(self.domain_to_ips.get(name, []))
            scope = "unresolved"
            if ips and home_country_lookup:
                flags = {home_country_lookup(ip) for ip in ips}
                flags.discard("unknown")
                if not flags:
                    scope = "unknown"
                elif flags == {"home"}:
                    scope = "domestic"
                elif "home" in flags:
                    scope = "mixed"
                else:
                    scope = "foreign"
            elif ips:
                scope = "resolved"
            rows.append({
                "domain": name,
                "queries": self.query_count.get(name, 0),
                "responses": self.response_count.get(name, 0),
                "qtypes": sorted(self.qtypes.get(name, [])),
                "ips": ips,
                "nxdomain": self.nxdomain.get(name, 0),
                "txt_count": len(self.txt.get(name, [])),
                "max_label_len": self.max_len_label.get(name, 0),
                "scope": scope,
            })
        return rows
