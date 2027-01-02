"""
VEIL address lookup: one address at a time, only when the user presses LOOKUP.
Reports what ip-api.com says. VEIL does not invent a risk score from it.
"""

import json
import logging
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Dict, Optional

from core.geo import SINGLE_URL
from core.names import is_local_ip

logger = logging.getLogger("veil.ipintel")


@dataclass
class IPReputation:
    ip: str = ""
    hostname: str = ""
    org: str = ""
    isp: str = ""
    asn: str = ""
    country: str = ""
    city: str = ""
    is_proxy: bool = False            # ip-api.com's single flag for proxy, VPN or Tor
    is_datacenter: bool = False
    status: str = "pending"           # pending, done, local, failed
    error: str = ""
    last_checked: float = 0.0

    @property
    def label(self) -> str:
        if self.status == "local":
            return "LOCAL"
        if self.status != "done":
            return "—"
        return "PROXY/VPN" if self.is_proxy else ("HOSTING" if self.is_datacenter else "NO FLAG")


def _fetch_one(ip: str) -> dict:
    url = SINGLE_URL.format(urllib.parse.quote(ip, safe=""))
    request = urllib.request.Request(url, headers={"User-Agent": "VEIL"})
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.loads(response.read(200_000).decode("utf-8"))


class IPIntelligence:
    def __init__(self, fetch=None, on_send=None):
        self._on_send = on_send or (lambda: None)
        self._cache: Dict[str, IPReputation] = {}
        self._fetch = fetch or _fetch_one

    def lookup(self, ip: str, hostname: str = "") -> IPReputation:
        known = self._cache.get(ip)
        if known and known.status != "failed":
            return known
        rep = IPReputation(ip=ip, hostname=hostname, last_checked=time.time())
        self._cache[ip] = rep
        if is_local_ip(ip):
            rep.org, rep.status = "Private network", "local"
        else:
            self._on_send()
            threading.Thread(target=self._run, args=(rep,), daemon=True).start()
        return rep

    def _run(self, rep: IPReputation):
        try:
            data = self._fetch(rep.ip)
        except Exception as e:
            rep.error, rep.status = f"ip-api.com did not answer ({type(e).__name__})", "failed"
            return
        if not isinstance(data, dict) or data.get("status") != "success":
            message = data.get("message", "no result") if isinstance(data, dict) else "no result"
            rep.error, rep.status = f"ip-api.com: {message}", "failed"
            return
        for field, key in (("org", "org"), ("isp", "isp"), ("asn", "as"), ("country", "country"), ("city", "city")):
            setattr(rep, field, str(data.get(key) or ""))
        rep.is_proxy, rep.is_datacenter = bool(data.get("proxy")), bool(data.get("hosting"))
        rep.status = "done"

    def get_cached(self, ip: str) -> Optional[IPReputation]:
        return self._cache.get(ip)

    @property
    def cache_size(self) -> int:
        return len(self._cache)
