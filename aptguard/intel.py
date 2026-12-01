# -*- coding: utf-8 -*-
"""IOC store: matching, editing, feed import. Privacy-safe online lookups (opt-in)."""
import json
import os
import re
import time
from urllib.parse import urlparse

from . import util

# `= 'value'` pairs inside a STIX indicator pattern: [ipv4-addr:value = '1.2.3.4'], [domain-name:value =
# 'evil.example'], [url:value = '...'], [file:hashes.'SHA-256' = '...'] ...
_STIX_VALUE = re.compile(r"=\s*'((?:[^'\\]|\\.)*)'")


class IntelStore(object):
    def __init__(self, cfg, path="iocs.json", demo=False):
        self.cfg = cfg
        self.path = path
        self.demo = demo  # demo IOCs are never written to the real file
        self.skipped_by_limit = 0   # feed entries refused because a limit was reached
        self.store = {"ip": {}, "domain": {}, "process": {}, "hash": {}}
        self._load()

    def _load(self):
        from .config import load_iocs
        if os.path.isfile(self.path):
            self.store = load_iocs(self.path)

    # ----- matching -----
    def match_ip(self, ip):
        return self.store["ip"].get(ip)

    def match_domain(self, name):
        hit = util.domain_suffix_match(name, self.store["domain"])
        return (hit, self.store["domain"][hit]) if hit else (None, None)

    def match_process(self, name):
        if not name:
            return None
        return self.store["process"].get(name.lower()) or self.store["process"].get(name)

    def match_hash(self, h):
        if not h:
            return None
        return self.store["hash"].get(h.lower())

    def match_ip_shared_cdn(self, ip, ip_to_domains):
        """On a shared CDN IP, flag if ANY associated domain is an IOC."""
        hits = []
        for dom in ip_to_domains.get(ip, []):
            name, meta = self.match_domain(dom)
            if name:
                hits.append((dom, name, meta))
        return hits

    # ----- editing / persistence -----
    def _put(self, ioc_type, key, meta):
        """Store one IOC if the configured limits allow it. -> 1 if stored, else 0.

        Feed import used to write straight into the store, so a big feed could ignore the per-type,
        total and value-length limits that manual adds respect."""
        limits = self.cfg["intel"]
        if len(key) > limits["max_value_len"]:
            raise ValueError("value too long")
        bucket = self.store[ioc_type]
        if key not in bucket:
            if len(bucket) >= limits["max_iocs_per_type"]:
                raise ValueError("per-type IOC limit reached")
            if sum(len(b) for b in self.store.values()) >= limits["max_iocs_total"]:
                raise ValueError("total IOC limit reached")
        bucket[key] = meta
        return 1

    def add(self, ioc_type, value, meta=None):
        if ioc_type not in self.store:
            raise ValueError("unknown IOC type")
        value = value.strip()
        key = value.lower() if ioc_type in ("domain", "hash") else value
        self._put(ioc_type, key, meta or {"source": "manual", "added": int(time.time())})
        return key

    def save(self):
        """Persist. Demo IOCs are never written. Preserves not-yet-displayed/expired entries."""
        if self.demo:
            return False
        tmp = self.path + ".tmp"
        data = {"version": 1}
        data.update({t: self.store[t] for t in ("ip", "domain", "process", "hash")})
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)
        return True

    # ----- feed import -----
    def import_feed(self, path, fmt="auto"):
        """Import IOC feed. Supported: plain, urlhaus, otx, misp, stix (best-effort)."""
        added = 0
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                raw = f.read()
        except OSError as e:
            raise ValueError("cannot read feed: %s" % e)
        if fmt == "auto":
            fmt = self._guess_format(path, raw)
        if fmt == "plain":
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                added += self._add_guess(line)
        else:
            try:
                data = json.loads(raw)
            except ValueError:
                raise ValueError("feed is not valid JSON for format %s" % fmt)
            added += self._import_json_feed(data, fmt)
        return added

    def _guess_format(self, path, raw):
        low = path.lower()
        if "urlhaus" in low:
            return "urlhaus"
        if "otx" in low:
            return "otx"
        if "misp" in low:
            return "misp"
        if "stix" in low or '"spec_version"' in raw:
            return "stix"
        stripped = raw.lstrip()
        return "misp" if stripped[:1] in "{[" else "plain"

    def _add_guess(self, value, meta=None):
        """File one indicator under the type it looks like. A URL is filed by its HOST (an IOC store
        has no URL type; the host is what the traffic shows). -> number stored (0 or 1)."""
        v = value.strip()
        if "://" in v:
            try:
                v = (urlparse(v).hostname or "").strip()
            except ValueError:
                return 0
        meta = meta or {"source": "feed"}
        try:
            if util.ip_obj(v):
                return self._put("ip", v, meta)
            if v.lower().endswith(".exe"):
                # before the host-name test: "evil.exe" looks like a host name, but `.exe` is a program
                return self._put("process", v.lower(), meta)
            if util.is_hostname_like(v):
                return self._put("domain", v.lower(), meta)
            if len(v) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in v):
                return self._put("hash", v.lower(), meta)
        except ValueError:
            self.skipped_by_limit += 1
        return 0

    def _import_json_feed(self, data, fmt):
        added = 0
        indicators = []
        as_list = lambda v: v if isinstance(v, list) else []
        if fmt == "stix":
            objs = data.get("objects") if isinstance(data, dict) else data
            for obj in as_list(objs):
                if isinstance(obj, dict) and obj.get("type") == "indicator":
                    pattern = str(obj.get("pattern", ""))
                    # the pattern is a small expression language; every quoted value on the right of
                    # an `=` is an indicator (address, domain, URL, hash)
                    indicators.extend(m.group(1).replace("\\'", "'") for m in _STIX_VALUE.finditer(pattern))
        elif fmt == "otx":
            pulses = data if isinstance(data, list) else (data.get("results", []) if isinstance(data, dict) else [])
            for pulse in as_list(pulses):
                for ind in as_list(pulse.get("indicators") if isinstance(pulse, dict) else None):
                    if isinstance(ind, dict):
                        indicators.append(ind.get("indicator", ""))
        elif fmt == "misp":
            events = data.get("response", data) if isinstance(data, dict) else data
            for ev in as_list(events if isinstance(events, list) else [events]):
                if not isinstance(ev, dict):
                    continue
                attrs = (ev.get("Event", {}) or ev).get("Attribute", [])
                for a in as_list(attrs):
                    if isinstance(a, dict):
                        indicators.append(a.get("value", ""))
        else:  # urlhaus json
            rows = data if isinstance(data, list) else (data.get("urls", []) if isinstance(data, dict) else [])
            for row in as_list(rows):
                if isinstance(row, dict):
                    indicators.append(row.get("url", row.get("host", "")))
        for ind in indicators:
            added += self._add_guess(str(ind))
        return added

    # ----- privacy-safe online lookup -----
    def can_lookup(self, value, ioc_type, incident_mode=False):
        """Gate external lookups: default off, incident forbids, no private/internal leaks."""
        if incident_mode:
            return False, "incident mode forbids all external lookups"
        if not self.cfg["intel"]["online_lookup"]:
            return False, "online lookup disabled (default)"
        if ioc_type == "ip":
            if not util.is_routable_external(value):
                return False, "refusing to look up private/loopback/reserved address"
        elif ioc_type == "domain":
            if util.is_internal_domain(value):
                return False, "refusing to look up internal/single-label domain"
        return True, "ok"
