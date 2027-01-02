"""
Names and addresses: everything VEIL uses to decide who a connection is with.

All matching here is on whole domain labels. "t.co" matches t.co and
sub.t.co. It does not match reddit.com or microsoft.com.
"""

import ipaddress
import re
import threading
import time
from collections import OrderedDict
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Domain matching
# ---------------------------------------------------------------------------

def clean_host(host: str) -> str:
    return (host or "").strip().strip(".").lower()


def match_domain(host: str, table) -> Optional[str]:
    """Return the most specific entry in `table` that is `host` or a parent of it."""
    labels = clean_host(host).split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in table:
            return candidate
    return None


_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "go", "gob", "nom"}


def site_of(host: str) -> str:
    """Best guess at the registered domain (no public suffix list needed)."""
    labels = clean_host(host).split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address((text or "").split("%")[0])
        return True
    except ValueError:
        return False


def is_local_ip(ip: str) -> bool:
    """True for anything that is not a public internet address."""
    try:
        addr = ipaddress.ip_address((ip or "").split("%")[0])
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    return not (mapped or addr).is_global or addr.is_multicast


# ---------------------------------------------------------------------------
# Companies
# ---------------------------------------------------------------------------

_COMPANIES = {
    "Google": "google.com googleapis.com gstatic.com youtube.com googlevideo.com ytimg.com doubleclick.net "
              "googleusercontent.com google-analytics.com googletagmanager.com googleadservices.com "
              "googlesyndication.com gvt1.com gvt2.com ggpht.com 1e100.net crashlytics.com app-measurement.com",
    "Microsoft": "microsoft.com msftconnecttest.com msftncsi.com msedge.net office.com office.net office365.com "
                 "live.com bing.com azure.com azure.net azureedge.net windows.com windows.net windowsupdate.com "
                 "msn.com skype.com outlook.com linkedin.com licdn.com clarity.ms adnxs.com sharepoint.com "
                 "trafficmanager.net microsoftonline.com github.com githubusercontent.com",
    "Meta": "facebook.com facebook.net fbcdn.net instagram.com cdninstagram.com whatsapp.com whatsapp.net "
            "meta.com fbsbx.com fb.com",
    "Amazon": "amazon.com amazonaws.com cloudfront.net aws.dev amazonvideo.com alexa.com amazon-adsystem.com "
              "media-amazon.com ssl-images-amazon.com",
    "Apple": "apple.com icloud.com mzstatic.com aaplimg.com itunes.com cdn-apple.com apple-dns.net",
    "ByteDance": "tiktok.com tiktokv.com tiktokcdn.com bytedance.com byteoversea.com",
    "Cloudflare": "cloudflare.com cloudflare.net cloudflareinsights.com cloudflare-dns.com",
    "Adobe": "adobe.com adobedtm.com omtrdc.net demdex.net typekit.net 2o7.net",
    "X Corp": "twitter.com twimg.com x.com t.co",
    "Netflix": "netflix.com nflxvideo.net nflximg.net nflxso.net nflxext.com",
    "Akamai": "akamai.com akamai.net akamaized.net akamaihd.net akamaiedge.net akamaitechnologies.com edgesuite.net "
              "edgekey.net",
    "Fastly": "fastly.com fastly.net fastlylb.net",
    "Oracle": "oracle.com eloqua.com bluekai.com addthis.com oraclecloud.com",
    "Yahoo": "yahoo.com yimg.com",
    "Samsung": "samsung.com samsungcloud.com samsungapps.com",
    "Spotify": "spotify.com scdn.co spotifycdn.com",
    "Snap": "snapchat.com sc-cdn.net snap.com snapkit.com",
}
COMPANY_DOMAINS: Dict[str, str] = {d: name for name, ds in _COMPANIES.items() for d in ds.split()}
# A few companies also use their name under country endings (google.de, amazon.co.uk).
_COUNTRY_BRANDS = {"google": "Google", "amazon": "Amazon", "yahoo": "Yahoo"}
_COUNTRY_ENDINGS = set("ae at au be bg br ca ch cl co.in co.jp co.kr co.nz co.uk co.za com.ar com.au com.br com.co "
                       "com.hk com.mx com.my com.ph com.sa com.sg com.tr com.tw com.ua com.vn cz de dk eg es fi fr gr "
                       "hu ie in it jp nl no pl pt ro sa se sg".split())


def resolve_company(hostname: str) -> str:
    """Company that runs this name, or "" if VEIL does not know."""
    host = clean_host(hostname)
    if not host:
        return ""
    hit = match_domain(host, COMPANY_DOMAINS)
    if hit:
        return COMPANY_DOMAINS[hit]
    brand, _, ending = site_of(host).partition(".")
    if brand in _COUNTRY_BRANDS and ending in _COUNTRY_ENDINGS:
        return _COUNTRY_BRANDS[brand]
    return ""


# ---------------------------------------------------------------------------
# Server name from a TLS ClientHello
# ---------------------------------------------------------------------------

_HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$")
# The public name shown when Encrypted Client Hello hides the real one.
ECH_COVER_NAMES = {"cloudflare-ech.com"}


def parse_sni(data: bytes) -> str:
    """Server name from a complete TLS ClientHello, or "" when there is none."""
    try:
        if len(data) < 6 or data[0] != 0x16 or data[1] != 0x03 or data[5] != 0x01:
            return ""
        # Join the handshake bytes, which may be split over several TLS records.
        body, pos = b"", 0
        while pos + 5 <= len(data) and data[pos] == 0x16:
            size = int.from_bytes(data[pos + 3:pos + 5], "big")
            body += data[pos + 5:pos + 5 + size]
            pos += 5 + size
        p = 4 + 2 + 32
        p += 1 + body[p]
        p += 2 + int.from_bytes(body[p:p + 2], "big")
        p += 1 + body[p]
        end = p + 2 + int.from_bytes(body[p:p + 2], "big")
        p += 2
        while p + 4 <= min(end, len(body)):
            kind = int.from_bytes(body[p:p + 2], "big")
            size = int.from_bytes(body[p + 2:p + 4], "big")
            ext = body[p + 4:p + 4 + size]
            p += 4 + size
            if kind == 0 and len(ext) >= 5 and ext[2] == 0:
                length = int.from_bytes(ext[3:5], "big")
                raw = ext[5:5 + length]
                if len(raw) != length:
                    return ""
                name = raw.decode("ascii", "ignore").lower()
                return name if _HOST_RE.match(name) else ""
    except IndexError:
        pass
    return ""


class HelloReader:
    """
    Collects a ClientHello that is spread over several TCP packets.
    Current browsers send hellos too big for one packet, so reading only
    the first packet would miss many names.
    """
    MAX_FLOWS, MAX_BYTES, MAX_AGE = 500, 17000, 10.0

    def __init__(self):
        self._open: "OrderedDict[tuple, dict]" = OrderedDict()

    def feed(self, flow: tuple, seq: int, payload: bytes) -> str:
        if not payload:
            return ""
        now = time.time()
        item = self._open.get(flow)
        if item is None:
            if len(payload) < 6 or payload[0] != 0x16 or payload[1] != 0x03 or payload[5] != 0x01:
                return ""
            item = {"start": seq, "parts": {}, "time": now}
            self._open[flow] = item
            while len(self._open) > self.MAX_FLOWS:
                self._open.popitem(last=False)
        offset = (seq - item["start"]) & 0xFFFFFFFF
        if offset > self.MAX_BYTES or now - item["time"] > self.MAX_AGE:
            self._open.pop(flow, None)
            return ""
        item["parts"][offset] = payload
        joined, pos = b"", 0
        for off in sorted(item["parts"]):
            if off > pos:
                break
            part = item["parts"][off]
            joined += part[pos - off:]
            pos = len(joined)
        name = parse_sni(joined)
        if name or self._complete(joined) or pos > self.MAX_BYTES:
            self._open.pop(flow, None)
        return "" if name in ECH_COVER_NAMES else name

    @staticmethod
    def _complete(data: bytes) -> bool:
        if len(data) < 9:
            return False
        need = int.from_bytes(data[6:9], "big") + 4
        have, pos = 0, 0
        while pos + 5 <= len(data):
            size = int.from_bytes(data[pos + 3:pos + 5], "big")
            have += min(size, len(data) - pos - 5)
            pos += 5 + size
        return have >= need


# ---------------------------------------------------------------------------
# Name book: what name goes with which address
# ---------------------------------------------------------------------------

class NameBook:
    """
    Learns names from DNS answers seen on the wire. Reverse lookups are only a
    fallback, run in the background, and never hold up capture.
    """
    MAX = 50000

    def __init__(self, reverse_lookup=None):
        self._lock = threading.Lock()
        self._dns: "OrderedDict[str, str]" = OrderedDict()
        self._reverse: "OrderedDict[str, str]" = OrderedDict()   # "" means "asked, no answer"
        self._aliases: "OrderedDict[str, Tuple[str, ...]]" = OrderedDict()
        self._queue: "OrderedDict[str, bool]" = OrderedDict()
        self._busy = ""                   # the address being looked up right now
        self._wake = threading.Event()
        self._worker: Optional[threading.Thread] = None
        self.reverse_enabled = True
        self._lookup = reverse_lookup or self._system_lookup

    @staticmethod
    def _system_lookup(ip: str) -> str:
        import socket
        try:
            return socket.gethostbyaddr(ip)[0]
        except OSError:
            return ""

    def _put(self, table, key, value):
        table[key] = value
        table.move_to_end(key)
        while len(table) > self.MAX:
            table.popitem(last=False)

    def learn_answer(self, name: str, ips: List[str], aliases: List[str] = ()):
        name = clean_host(name)
        if not name:
            return
        with self._lock:
            for ip in ips:
                self._put(self._dns, ip, name)
            chain = tuple(a for a in (clean_host(x) for x in aliases) if a and a != name)
            if chain:
                self._put(self._aliases, name, chain)

    def aliases(self, name: str) -> Tuple[str, ...]:
        return self._aliases.get(clean_host(name), ())

    def name_for(self, ip: str) -> Tuple[str, str]:
        """(name, how VEIL knows it). Returns at once; may start a background lookup."""
        with self._lock:
            if ip in self._dns:
                return self._dns[ip], "dns"
            if ip in self._reverse:
                name = self._reverse[ip]
                return (name, "reverse") if name else ("", "")
            if self.reverse_enabled and ip != self._busy and not is_local_ip(ip) and len(self._queue) < 1000:
                self._queue[ip] = True
                if self._worker is None or not self._worker.is_alive():
                    self._worker = threading.Thread(target=self._work, daemon=True)
                    self._worker.start()
                self._wake.set()
        return "", ""

    def _work(self):
        while True:
            with self._lock:
                ip = self._queue.popitem(last=False)[0] if self._queue else None
                self._busy = ip or ""
                if ip is None:
                    self._wake.clear()
            if ip is None:
                self._wake.wait()
                continue
            try:
                name = clean_host(self._lookup(ip))
            except Exception:
                name = ""
            with self._lock:
                self._put(self._reverse, ip, "" if is_ip(name) else name)
                self._busy = ""
