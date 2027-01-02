"""
Location lookups through ip-api.com.

OFF unless the user turns them on. The free ip-api.com service has no HTTPS,
so every address looked up travels unencrypted and is seen by ip-api.com and
by anyone on the path. Nothing in this file runs until `enabled` is True.
"""

import json
import logging
import threading
import time
import urllib.parse
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass
from typing import Dict, List, Optional

from core.names import is_ip, is_local_ip

logger = logging.getLogger("veil.geo")

BATCH_URL = "http://ip-api.com/batch?fields=status,query,country,countryCode,region,city,lat,lon,org,isp,as"
SINGLE_URL = "http://ip-api.com/json/{}?fields=status,message,query,country,countryCode,city,org,isp,as,proxy,hosting"
BATCH_SIZE = 100
SECONDS_BETWEEN_CALLS = 4.5        # the free tier allows 15 batch calls a minute
MAX_CACHE = 20000


@dataclass
class GeoInfo:
    ip: str = ""
    city: str = "Unknown"
    region: str = ""
    country: str = "??"
    country_code: str = "??"
    lat: float = 0.0
    lng: float = 0.0
    org: str = "Unknown"
    isp: str = ""
    asn: str = ""

    @property
    def located(self) -> bool:
        return self.country_code not in ("??", "LO")


def _post_batch(ips: List[str]) -> list:
    request = urllib.request.Request(BATCH_URL, data=json.dumps(ips).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "VEIL"})
    with urllib.request.urlopen(request, timeout=8) as response:
        return json.loads(response.read(2_000_000).decode("utf-8"))


class GeoIPResolver:
    def __init__(self, fetch=None):
        self.enabled = False
        self.sent = 0                 # public addresses sent to ip-api.com this session
        self.last_error = ""
        self._fetch = fetch or _post_batch
        self._cache: "OrderedDict[str, GeoInfo]" = OrderedDict()
        self._waiting: "OrderedDict[str, bool]" = OrderedDict()
        self._tries: Dict[str, int] = {}
        self._lock = threading.Lock()
        self._worker: Optional[threading.Thread] = None
        self._new: List[GeoInfo] = []

    def set_enabled(self, on: bool):
        self.enabled = bool(on)
        if not on:
            with self._lock:
                self._waiting.clear()

    @staticmethod
    def is_private(ip: str) -> bool:
        return is_local_ip(ip)

    def resolve(self, ip: str) -> GeoInfo:
        """Cached location, or a blank one. Queues a lookup only when enabled."""
        hit = self._cache.get(ip)
        if hit:
            return hit
        if is_local_ip(ip):
            return GeoInfo(ip=ip, city="Local Network", country="LOCAL", country_code="LO", org="Private Network")
        if self.enabled and is_ip(ip):
            with self._lock:
                if self._tries.get(ip, 0) < 2 and len(self._waiting) < 5000:
                    self._waiting[ip] = True
                if self._worker is None or not self._worker.is_alive():
                    self._worker = threading.Thread(target=self._work, daemon=True)
                    self._worker.start()
        return GeoInfo(ip=ip)

    def _work(self):
        time.sleep(0.5)               # let a first handful collect
        idle = 0
        while idle < 20:
            if self.step():
                idle = 0
                time.sleep(SECONDS_BETWEEN_CALLS)
            else:
                idle += 1
                time.sleep(0.5)

    def step(self) -> int:
        """Send one batch. Returns how many addresses were sent."""
        with self._lock:
            if not self.enabled or not self._waiting:
                return 0
            ips = [self._waiting.popitem(last=False)[0] for _ in range(min(BATCH_SIZE, len(self._waiting)))]
            for ip in ips:
                self._tries[ip] = self._tries.get(ip, 0) + 1
            if len(self._tries) > MAX_CACHE:
                self._tries.clear()
        self.sent += len(ips)
        try:
            rows = self._fetch(ips)
            self.last_error = ""
        except Exception as e:
            self.last_error = f"ip-api.com did not answer ({type(e).__name__})"
            logger.debug("Location lookup failed: %s", e)
            return len(ips)
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict) or row.get("status") != "success" or row.get("query") not in ips:
                continue
            try:
                geo = GeoInfo(ip=row["query"], city=str(row.get("city") or "Unknown"), region=str(row.get("region") or ""),
                              country=str(row.get("country") or "Unknown"), country_code=str(row.get("countryCode") or "??"),
                              lat=float(row.get("lat") or 0), lng=float(row.get("lon") or 0),
                              org=str(row.get("org") or row.get("isp") or "Unknown"), isp=str(row.get("isp") or ""),
                              asn=str(row.get("as") or ""))
            except (TypeError, ValueError):
                continue
            with self._lock:
                self._cache[geo.ip] = geo
                self._new.append(geo)
                self._new = self._new[-500:]
                while len(self._cache) > MAX_CACHE:
                    self._cache.popitem(last=False)
        return len(ips)

    def count_one(self):
        """A lookup the user made by hand also left this computer."""
        self.sent += 1

    def take_new(self) -> List[GeoInfo]:
        """Locations learned since the last call."""
        with self._lock:
            new, self._new = self._new, []
        return new

    def get_cached(self, ip: str) -> Optional[GeoInfo]:
        return self._cache.get(ip)

    @property
    def cache_size(self) -> int:
        return len(self._cache)
