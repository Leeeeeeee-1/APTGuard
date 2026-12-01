# -*- coding: utf-8 -*-
"""Shared helpers: hashing, entropy, IP classification, HTML/JS escaping, safe stats.

Kept dependency-free and compatible with Python 3.8 (Windows 7).
"""
import functools
import hashlib
import ipaddress
import math
import re
import statistics

# ---------------------------------------------------------------------------
# Hashing
# ---------------------------------------------------------------------------

def sha256_file(path, chunk=1024 * 1024):
    """Return lowercase hex sha256 of a file, or None on error."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(chunk), b""):
                h.update(block)
        return h.hexdigest()
    except OSError:
        return None


def stable_id(*parts):
    """Deterministic short id from arbitrary parts (used for finding ids)."""
    raw = "|".join("" if p is None else str(p) for p in parts)
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Entropy (for DGA / encoded subdomain detection)
# ---------------------------------------------------------------------------

def shannon_entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    ent = 0.0
    for c in freq.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


# ---------------------------------------------------------------------------
# IP classification
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=131072)
def _ip_obj_cached(ip):
    try:
        return ipaddress.ip_address(ip)
    except ValueError:
        return None


def ip_obj(ip):
    """The ipaddress object for `ip`, or None. Parsing is the hot spot of flow analysis (every flow is
    classified several times), and the same few thousand addresses repeat, so results are cached."""
    if not isinstance(ip, str):
        try:
            return ipaddress.ip_address(ip)
        except (ValueError, TypeError):
            return None
    return _ip_obj_cached(ip)


_LAN_NETS = [ipaddress.ip_network(n) for n in
             ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def is_lan_ip(ip):
    """A host on a private network (RFC 1918, carrier-grade NAT, IPv6 unique-local). Unlike
    is_private_ip this is NOT true for the documentation ranges (203.0.113.0/24 ...),
    loopback, link-local or multicast addresses."""
    o = ip_obj(ip)
    return bool(o is not None and any(o.version == n.version and o in n for n in _LAN_NETS))


def is_local_ip(ip):
    """Not a place on the internet: a LAN host, loopback, link-local, multicast or unspecified."""
    o = ip_obj(ip)
    if o is None:
        return False
    return bool(is_lan_ip(ip) or o.is_loopback or o.is_link_local or o.is_multicast or o.is_unspecified)


def is_private_ip(ip):
    o = ip_obj(ip)
    if o is None:
        return False
    return bool(
        o.is_private or o.is_loopback or o.is_link_local
        or o.is_multicast or o.is_reserved or o.is_unspecified
    )


def is_routable_external(ip):
    """True only for globally routable addresses that are safe to look up / geo-locate."""
    o = ip_obj(ip)
    if o is None:
        return False
    return o.is_global and not o.is_multicast


def ip_version(ip):
    o = ip_obj(ip)
    return o.version if o else None


# ---------------------------------------------------------------------------
# Domain helpers
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9_-]{1,63}\.)+[a-zA-Z]{2,63}$")


def is_hostname_like(value):
    """True if value looks like a DNS hostname (not an IP, not a hash)."""
    if not value or "." not in value:
        return False
    if ip_obj(value):
        return False
    return bool(_DOMAIN_RE.match(value))


def domain_suffix_match(name, ioc_domains):
    """Return matching IOC domain if `name` equals or is a subdomain of one."""
    if not name:
        return None
    name = name.rstrip(".").lower()
    labels = name.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in ioc_domains:
            return candidate
    return None


def is_internal_domain(name):
    """Internal / reserved names that must never leave the host for lookups."""
    if not name:
        return True
    n = name.rstrip(".").lower()
    if "." not in n:
        return True  # single-label host name
    for suffix in (".local", ".internal", ".lan", ".corp", ".home", ".intranet"):
        if n.endswith(suffix):
            return True
    return False


# ---------------------------------------------------------------------------
# Timing stats (heartbeat / beacon)
# ---------------------------------------------------------------------------

def intervals(timestamps):
    ts = sorted(t for t in timestamps if t is not None)
    return [b - a for a, b in zip(ts, ts[1:]) if (b - a) >= 0]


def coefficient_of_variation(values):
    """CV = stddev / mean. Low CV => highly regular (beacon-like)."""
    vals = [v for v in values if v is not None]
    if len(vals) < 2:
        return None
    mean = statistics.fmean(vals)
    if mean <= 0:
        return None
    try:
        sd = statistics.pstdev(vals)
    except statistics.StatisticsError:
        return None
    return sd / mean


# ---------------------------------------------------------------------------
# Escaping for safe HTML report embedding
# ---------------------------------------------------------------------------

def html_escape(value):
    s = "" if value is None else str(value)
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def json_for_script(obj):
    """Serialize JSON for embedding inside a <script> tag safely."""
    import json
    txt = json.dumps(obj, ensure_ascii=False, default=str)
    # Prevent </script> breakout and JS line-separator issues.
    txt = txt.replace("</", "<\\/")
    # `<!--` followed by `<script` switches an HTML parser into a state in which the closing tag no
    # longer ends the block, so the rest of the page would be swallowed as script text
    txt = txt.replace("<!--", "<\\u0021--")
    txt = txt.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    return txt


_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$")


def parse_ts(value):
    """Best-effort timestamp -> epoch seconds (float), or None.

    Accepts epoch seconds, epoch milliseconds, and ISO-8601 strings (with 'Z' or an
    offset, any number of fractional digits, as Sysmon emits 7). A naive ISO string
    is treated as UTC. Never raises.
    """
    import calendar
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if v <= 0:
            return None
        return v / 1000.0 if v > 1e11 else v
    s = str(value).strip()
    if not s:
        return None
    if re.match(r"^\d+(\.\d+)?$", s):
        return parse_ts(float(s))
    m = _ISO_RE.match(s)
    if not m:
        return None
    y, mo, d, h, mi, sec, frac, tz = m.groups()
    try:
        base = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(sec), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    if frac:
        base += float("0." + frac[:6])
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        base -= sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
    return float(base)


def clamp(value, lo, hi):
    return max(lo, min(hi, value))


def truncate(text, limit):
    s = "" if text is None else str(text)
    if len(s) <= limit:
        return s
    return s[:limit] + "...<truncated %d chars>" % (len(s) - limit)
