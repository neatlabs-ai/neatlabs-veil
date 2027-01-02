"""
VEIL capture engine.

Two ways to watch:
  scapy        reads real packets (administrator or root). Names come from DNS
               answers and TLS hellos, and byte counts are real.
  psutil_poll  asks the operating system which connections are open. No packets,
               no bytes, few names. VEIL calls this LIMITED and says so.

NEATLABS™ Intelligence Technology
Open Source — github.com/neatlabs-ai
"""

import csv
import json
import logging
import os
import socket
import threading
import time
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Set

from core.geo import GeoInfo, GeoIPResolver
from core.names import (COMPANY_DOMAINS, HelloReader, NameBook, clean_host, is_ip, is_local_ip, match_domain,
                        resolve_company, site_of)
from core.version import __version__

logger = logging.getLogger("veil.sniffer")

__all__ = ["SnifferEngine", "ConnectionInfo", "GeoInfo", "TrackerDetector", "resolve_company", "COMPANY_DOMAINS",
           "grade_for"]


def grade_for(score: float) -> str:
    """One grading scale, used everywhere. The score is exposure: lower is better."""
    for limit, grade in ((16, "A"), (36, "B"), (56, "C"), (76, "D")):
        if score < limit:
            return grade
    return "F"


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class ConnectionInfo:
    """One captured packet, or one open connection in limited mode."""
    timestamp: float = 0.0
    src_ip: str = ""
    src_port: int = 0
    dst_ip: str = ""
    dst_port: int = 0
    protocol: str = "TCP"
    length: int = 0
    app_name: str = "Unknown"
    app_pid: int = 0
    dst_host: str = ""                # name of the far end, or its address
    name_source: str = ""             # sni, dns, reverse, or "" when unnamed
    geo: Optional[GeoInfo] = None
    is_tracker: bool = False
    tracker_name: str = ""
    tracker_company: str = ""
    tracker_category: str = ""
    tracker_severity: str = ""
    tracker_domain: str = ""
    possible_tracker: str = ""        # looks like telemetry by name only
    is_outbound: bool = True
    opens: bool = False               # first packet of a connection this machine starts
    dns_query: str = ""
    flags: str = ""

    @property
    def remote_ip(self) -> str:
        return self.dst_ip if self.is_outbound else self.src_ip

    @property
    def remote_port(self) -> int:
        return self.dst_port if self.is_outbound else self.src_port

    @property
    def local_port(self) -> int:
        return self.src_port if self.is_outbound else self.dst_port

    @property
    def flow(self) -> tuple:
        return (self.protocol, self.local_port, self.remote_ip, self.remote_port)

    @property
    def direction(self) -> str:
        return "OUT" if self.is_outbound else "IN"

    @property
    def proto_display(self) -> str:
        """Named by port number, which is how the traffic is normally used."""
        ports = (self.dst_port, self.src_port)
        if 443 in ports:
            return "QUIC" if self.protocol == "UDP" else "HTTPS"
        if 80 in ports and self.protocol == "TCP":
            return "HTTP"
        if 53 in ports:
            return "DNS"
        return self.protocol


@dataclass
class AppTrafficStats:
    name: str = ""
    pid: int = 0
    total_bytes_sent: int = 0
    total_bytes_recv: int = 0
    packet_count: int = 0
    tracker_hits: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    destinations: Set[str] = field(default_factory=set)
    trackers: Set[str] = field(default_factory=set)


@dataclass
class SessionStats:
    start_time: float = 0.0
    total_packets: int = 0
    total_bytes: int = 0
    total_sessions: int = 0
    total_dns_queries: int = 0
    unique_endpoints: Set[str] = field(default_factory=set)
    unique_destinations: Set[str] = field(default_factory=set)
    trackers_found: Set[str] = field(default_factory=set)
    tracker_details: Dict[str, dict] = field(default_factory=dict)
    possible_trackers: Dict[str, str] = field(default_factory=dict)
    http_hosts: Set[str] = field(default_factory=set)
    public_named: Set[str] = field(default_factory=set)
    public_seen: Set[str] = field(default_factory=set)
    tracker_bytes: int = 0
    protocols: Dict[str, int] = field(default_factory=lambda: defaultdict(int))
    privacy_score: float = 0.0
    alerts: List[dict] = field(default_factory=list)
    countries: Dict[str, int] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Tracker detection
# ---------------------------------------------------------------------------

class TrackerDetector:
    """
    check()    the name is, or is under, a domain on the tracker list.
    possible() the name merely contains a word such as "telemetry". That is a
               hint, so it is never counted as a tracker.
    """

    def __init__(self, db_path: str = None):
        path = db_path or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                       "data", "trackers.json")
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.trackers: Dict[str, dict] = {clean_host(k): v for k, v in data["trackers"].items()}
        self._hints = {w: "telemetry" for w in data.get("telemetry_domains", [])}
        self._hints.update({w: "advertising" for w in data.get("ad_domains", [])})

    def check(self, hostname: str, aliases=()) -> Optional[dict]:
        hit = match_domain(hostname, self.trackers)
        if hit:
            return dict(self.trackers[hit], domain=hit)
        for alias in aliases:
            hit = match_domain(alias, self.trackers)
            if hit:
                info = dict(self.trackers[hit], domain=hit)
                info["name"] += f" (hidden behind {clean_host(hostname)})"
                return info
        return None

    def possible(self, hostname: str) -> str:
        host = clean_host(hostname)
        if not host or is_ip(host):
            return ""
        front = host[:-len(site_of(host))].strip(".")
        for label in front.split("."):
            for word in label.replace("_", "-").split("-"):
                if word in self._hints:
                    return self._hints[word]
        return ""


# ---------------------------------------------------------------------------
# Which program owns a connection
# ---------------------------------------------------------------------------

class ProcessResolver:
    """Looks up the program by local port. At most one system scan a second."""

    def __init__(self):
        self._ports: Dict[tuple, int] = {}
        self._names: Dict[int, str] = {}
        self._flows: "OrderedDict[tuple, tuple]" = OrderedDict()
        self._last = 0.0
        try:
            import psutil
            self._psutil = psutil
        except ImportError:
            self._psutil = None

    def _refresh(self):
        now = time.time()
        if now - self._last < 1.0:
            return
        self._last = now
        try:
            self._ports = {("UDP" if c.type == socket.SOCK_DGRAM else "TCP", c.laddr.port): c.pid
                           for c in list_connections(self._psutil) if c.pid and c.laddr}
        except Exception as e:
            logger.debug("Port scan failed: %s", e)

    def _name(self, pid: int) -> str:
        if pid not in self._names:
            try:
                self._names[pid] = self._psutil.Process(pid).name()
            except Exception:
                return ""
            if len(self._names) > 5000:
                self._names.clear()
        return self._names.get(pid, "")

    def resolve(self, flow: tuple, local_port: int, protocol: str) -> tuple:
        if flow in self._flows:
            return self._flows[flow]
        if self._psutil is None or not local_port:
            return "Unknown", 0
        if (protocol, local_port) not in self._ports:
            self._refresh()
        pid = self._ports.get((protocol, local_port))
        name = self._name(pid) if pid else ""
        if not name:
            return "Unknown", 0
        self._flows[flow] = (name, pid)
        if len(self._flows) > 20000:
            self._flows.popitem(last=False)
        return name, pid


def list_connections(psutil):
    """Open connections. On macOS without root, falls back to the user's own programs."""
    try:
        return psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        found = []
        for proc in psutil.process_iter():
            try:
                getter = getattr(proc, "net_connections", None) or proc.connections
                for c in getter(kind="inet"):
                    found.append(_OwnConnection(c, proc.pid))
            except (psutil.Error, OSError):
                continue
        return found


class _OwnConnection:
    def __init__(self, c, pid):
        self.laddr, self.raddr, self.type, self.status, self.pid = c.laddr, c.raddr, c.type, c.status, pid


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

COMMON_PORTS = {80, 443, 53, 853, 123, 22, 25, 110, 143, 465, 587, 993, 995, 1935, 3478, 5222, 5223, 5228, 8080, 8443,
                19302, 27015}
# Endings with a long history of abuse. Country codes of ordinary nations are not here on purpose.
ABUSED_ENDINGS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "buzz", "click", "bid", "loan", "racing", "win"}
MODE_LABELS = {"scapy": "FULL CAPTURE", "psutil_poll": "LIMITED (NO PACKETS)", "none": "NO CAPTURE METHOD"}


class SnifferEngine:
    def __init__(self, interface: str = None):
        self.interface = interface
        self.running = False
        self.names = NameBook()
        self.tracker_detector = TrackerDetector()
        self.geo_resolver = GeoIPResolver()
        self.process_resolver = ProcessResolver()
        self.mode_reason = ""
        self.packet_errors = 0
        self._run_id = 0
        self._paused_at = 0.0
        self._callbacks: List[Callable] = []
        self._alert_callbacks: List[Callable] = []
        self._lock = threading.RLock()
        self._current_bps = 0.0
        self._local_ips: Set[str] = set()
        self._local_checked = 0.0
        self._capture_mode = self._detect_mode()
        self._get_local_ips()
        self.reset()

    # ---- set-up ----
    def _detect_mode(self) -> str:
        try:
            import scapy  # noqa: F401
            return "scapy"
        except ImportError:
            self.mode_reason = "scapy is not installed"
        try:
            import psutil  # noqa: F401
            return "psutil_poll"
        except ImportError:
            self.mode_reason = "neither scapy nor psutil is installed"
            return "none"

    def _get_local_ips(self):
        self._local_checked = time.time()
        found = {"127.0.0.1", "::1"}
        try:
            import psutil
            for addrs in psutil.net_if_addrs().values():
                found.update(a.address.split("%")[0].lower() for a in addrs
                             if a.family in (socket.AF_INET, socket.AF_INET6))
        except Exception:
            try:
                found.add(socket.gethostbyname(socket.gethostname()))
            except OSError:
                pass
        self._local_ips = found

    def reset(self):
        """Forget everything captured so far."""
        with self._lock:
            self.stats = SessionStats(start_time=time.time())
            self.app_stats: Dict[str, AppTrafficStats] = {}
            self.dest_stats: Dict[str, dict] = {}
            self.company_stats: Dict[str, dict] = {}
            self.connections: List[ConnectionInfo] = []
            self._flow_names: "OrderedDict[tuple, tuple]" = OrderedDict()
            self._flows_seen: "OrderedDict[tuple, bool]" = OrderedDict()
            self._hellos = HelloReader()
            self._alerted: Set[tuple] = set()
            self._paused_at = 0.0 if self.running else time.time()

    def on_packet(self, callback: Callable):
        self._callbacks.append(callback)

    def on_alert(self, callback: Callable):
        self._alert_callbacks.append(callback)

    def start(self):
        """Start, or carry on with, a session. Use reset() to begin again."""
        if self.running:
            return
        if self._paused_at:
            self.stats.start_time += time.time() - self._paused_at
            self._paused_at = 0.0
        self._get_local_ips()
        self._run_id += 1
        self.running = True
        threading.Thread(target=self._capture_loop, args=(self._run_id,), daemon=True).start()
        threading.Thread(target=self._clock_loop, args=(self._run_id,), daemon=True).start()

    def stop(self):
        if self.running:
            self.running = False
            self._paused_at = time.time()
            self._current_bps = 0.0
            self.update_score()

    def _live(self, run_id: int) -> bool:
        return self.running and run_id == self._run_id

    @property
    def elapsed(self) -> float:
        return max(0.0, (self._paused_at or time.time()) - self.stats.start_time)

    # ---- capture ----
    def _capture_loop(self, run_id: int):
        if self._capture_mode == "scapy":
            try:
                self._capture_scapy(run_id)
                return
            except PermissionError:
                self.mode_reason = "packet capture needs administrator or root"
            except Exception as e:
                self.mode_reason = f"packet capture could not start: {str(e)[:140] or type(e).__name__}"
            if not self._live(run_id):
                return
            logger.warning("Limited mode: %s", self.mode_reason)
            self._capture_mode = "psutil_poll"
        self._capture_psutil_poll(run_id)

    def _capture_scapy(self, run_id: int):
        from scapy.all import sniff

        def handle(pkt):
            if not self._live(run_id):
                return
            try:
                conn = self.read_packet(pkt)
                if conn:
                    self._process_connection(conn)
            except Exception as e:       # one bad packet must never end the capture
                self.packet_errors += 1
                logger.debug("Skipped a packet: %s", e)

        sniff(iface=self.interface, prn=handle, store=False, stop_filter=lambda _: not self._live(run_id))

    def read_packet(self, pkt) -> Optional[ConnectionInfo]:
        """Turn a scapy packet into a ConnectionInfo, learning names on the way."""
        from scapy.layers.dns import DNS
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        layer = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if layer is None:
            return None
        src, dst = str(layer.src).lower(), str(layer.dst).lower()
        conn = ConnectionInfo(timestamp=time.time(), src_ip=src, dst_ip=dst, length=len(pkt), protocol="OTHER")
        if src not in self._local_ips and dst not in self._local_ips and time.time() - self._local_checked > 30:
            self._get_local_ips()        # the machine may have joined a new network
        conn.is_outbound = src in self._local_ips
        tcp, udp = pkt.getlayer(TCP), pkt.getlayer(UDP)
        if tcp is not None:
            conn.protocol, conn.src_port, conn.dst_port = "TCP", tcp.sport, tcp.dport
            conn.flags = str(tcp.flags)
            conn.opens = conn.is_outbound and "S" in conn.flags and "A" not in conn.flags
            if conn.is_outbound and tcp.dport != 53:
                name = self._hellos.feed(conn.flow, tcp.seq, bytes(tcp.payload))
                if name:
                    self._set_flow_name(conn.flow, name, "sni")
        elif udp is not None:
            conn.protocol, conn.src_port, conn.dst_port = "UDP", udp.sport, udp.dport
            conn.opens = conn.is_outbound
        dns = pkt.getlayer(DNS)
        if dns is not None and 53 in (conn.src_port, conn.dst_port):
            self._read_dns(dns, conn)
        return conn

    def _read_dns(self, dns, conn):
        question = dns.qd[0] if isinstance(dns.qd, list) else dns.qd
        if not question:
            return
        name = clean_host(question.qname.decode("utf-8", "ignore"))
        if dns.qr == 0:
            conn.dns_query = name
            return
        answers, rr = [], dns.an
        if isinstance(rr, list):
            answers = rr
        else:
            while rr is not None and hasattr(rr, "rdata"):
                answers.append(rr)
                rr = rr.payload or None
        ips, aliases = [], []
        for rr in answers:
            if rr.type in (1, 28):
                ips.append(str(rr.rdata).lower())
            elif rr.type == 5:
                target = rr.rdata
                aliases.append(target.decode("utf-8", "ignore") if isinstance(target, bytes) else str(target))
        self.names.learn_answer(name, [ip for ip in ips if is_ip(ip)], aliases)

    def _capture_psutil_poll(self, run_id: int):
        try:
            import psutil
        except ImportError:
            self._capture_mode, self.mode_reason = "none", "neither scapy nor psutil is installed"
            return
        seen: Set[tuple] = set()
        while self._live(run_id):
            try:
                current = list_connections(psutil)
                listening = {c.laddr.port for c in current if c.laddr and c.status == psutil.CONN_LISTEN}
                keys = set()
                for c in current:
                    if not c.raddr or not c.laddr:
                        continue
                    proto = "UDP" if c.type == socket.SOCK_DGRAM else "TCP"
                    key = (proto, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port)
                    keys.add(key)
                    if key in seen or not self._live(run_id):
                        continue
                    outbound = c.laddr.port not in listening
                    near, far = (c.laddr.ip, c.laddr.port), (c.raddr.ip, c.raddr.port)
                    (src, sport), (dst, dport) = (near, far) if outbound else (far, near)
                    name = self.process_resolver._name(c.pid) if c.pid else ""
                    self._process_connection(ConnectionInfo(
                        timestamp=time.time(), src_ip=src.lower(), src_port=sport, dst_ip=dst.lower(), dst_port=dport,
                        protocol=proto, app_name=name or "Unknown", app_pid=c.pid or 0,
                        is_outbound=outbound, opens=outbound))
                seen = keys
            except Exception as e:
                logger.debug("Connection list failed: %s", e)
            time.sleep(0.5)

    # ---- names ----
    def _set_flow_name(self, flow, name, source):
        self._flow_names[flow] = (name, source)
        self._flow_names.move_to_end(flow)
        while len(self._flow_names) > 20000:
            self._flow_names.popitem(last=False)

    def _name_connection(self, conn):
        known = self._flow_names.get(conn.flow)
        if not known:
            known = self.names.name_for(conn.remote_ip)
            if known[0] and known[1] == "dns":
                self._set_flow_name(conn.flow, *known)
        conn.name_source = known[1]
        conn.dst_host = known[0] or conn.remote_ip

    # ---- accounting ----
    def _process_connection(self, conn: ConnectionInfo):
        with self._lock:
            new_flow = conn.flow not in self._flows_seen
            if new_flow:
                self._flows_seen[conn.flow] = True
                while len(self._flows_seen) > 20000:
                    self._flows_seen.popitem(last=False)
            self._name_connection(conn)
            if conn.app_name == "Unknown":
                conn.app_name, conn.app_pid = self.process_resolver.resolve(conn.flow, conn.local_port, conn.protocol)
            conn.geo = self.geo_resolver.resolve(conn.remote_ip)
            named = conn.dst_host != conn.remote_ip
            if named:
                tracker = self.tracker_detector.check(conn.dst_host, self.names.aliases(conn.dst_host))
                if tracker:
                    conn.is_tracker = True
                    conn.tracker_name = tracker["name"]
                    conn.tracker_company = tracker.get("company", "Unknown")
                    conn.tracker_category = tracker.get("category", "Unknown")
                    conn.tracker_severity = tracker.get("severity", "medium")
                    conn.tracker_domain = tracker["domain"]
                else:
                    conn.possible_tracker = self.tracker_detector.possible(conn.dst_host)
            self._count(conn, named, new_flow)
            self._check_alerts(conn)
        for cb in self._callbacks:
            try:
                cb(conn)
            except Exception as e:
                logger.debug("Callback error: %s", e)

    def _count(self, conn, named, new_flow):
        stats, now, host, ip = self.stats, time.time(), conn.dst_host, conn.remote_ip
        stats.total_packets += 1
        stats.total_bytes += conn.length
        stats.unique_endpoints.add(ip)
        stats.protocols[conn.proto_display] += 1
        if conn.opens and new_flow and conn.proto_display != "DNS":
            stats.total_sessions += 1
        if conn.dns_query:
            stats.total_dns_queries += 1
        if conn.proto_display == "HTTP" and not is_local_ip(ip):
            stats.http_hosts.add(host)
        if not is_local_ip(ip):
            stats.public_seen.add(ip)
            if named:
                stats.public_named.add(ip)

        app = self.app_stats.get(conn.app_name)
        if app is None:
            app = self.app_stats[conn.app_name] = AppTrafficStats(name=conn.app_name, pid=conn.app_pid, first_seen=now)
        if named and ip in self.dest_stats:       # the address was counted before its name was known
            old = self.dest_stats.pop(ip)
            stats.unique_destinations.discard(ip)
            for a in self.app_stats.values():
                if ip in a.destinations:
                    a.destinations.discard(ip)
                    a.destinations.add(host)
            dest = self.dest_stats.setdefault(host, {"bytes": 0, "sent": 0, "packets": 0})
            for key in ("bytes", "sent", "packets"):
                dest[key] += old[key]
        dest = self.dest_stats.setdefault(host, {"bytes": 0, "sent": 0, "packets": 0})
        dest["bytes"] += conn.length
        dest["sent"] += conn.length if conn.is_outbound else 0
        dest["packets"] += 1
        dest.update(host=host, ip=ip, geo=conn.geo, source=conn.name_source)
        stats.unique_destinations.add(host)

        app.packet_count += 1
        app.last_seen = now
        app.destinations.add(host)
        if conn.is_outbound:
            app.total_bytes_sent += conn.length
        else:
            app.total_bytes_recv += conn.length

        if conn.is_tracker:
            app.tracker_hits += 1
            app.trackers.add(conn.tracker_name)
            stats.tracker_bytes += conn.length
            stats.trackers_found.add(conn.tracker_name)
            item = stats.tracker_details.setdefault(conn.tracker_name, {
                "company": conn.tracker_company, "category": conn.tracker_category, "severity": conn.tracker_severity,
                "domain": conn.tracker_domain, "hosts": set(), "apps": set(), "packets": 0, "bytes": 0})
            item["hosts"].add(host)
            item["apps"].add(conn.app_name)
            item["packets"] += 1
            item["bytes"] += conn.length
        elif conn.possible_tracker:
            stats.possible_trackers[host] = conn.possible_tracker

        company = (conn.tracker_company if conn.is_tracker else "") or resolve_company(host if named else "")
        if company and company != "Unknown":
            item = self.company_stats.setdefault(company, {"bytes": 0, "apps": set(), "trackers": 0, "connections": 0})
            item["bytes"] += conn.length
            item["apps"].add(conn.app_name)
            item["connections"] += 1
            item["trackers"] += 1 if conn.is_tracker else 0

        self.connections.append(conn)
        if len(self.connections) > 50000:
            self.connections = self.connections[-25000:]

    # ---- what VEIL can and cannot see ----
    def visibility(self) -> dict:
        """Is there enough to grade? Says why not in plain words."""
        seen, named = len(self.stats.public_seen), len(self.stats.public_named & self.stats.public_seen)
        reason = ""
        if self._capture_mode != "scapy":
            why = f" ({self.mode_reason})" if self.mode_reason else ""
            reason = f"Limited mode{why}: no packets, no byte counts, and few names, so trackers can be missed."
        elif self.stats.total_packets < 200:
            reason = "Not enough traffic captured yet."
        elif seen and named / seen < 0.6:
            reason = f"Only {named} of {seen} internet addresses could be named, so trackers can be missed."
        return {"enough": not reason, "reason": reason, "named": named, "seen": seen}

    def update_score(self):
        """
        Exposure, 0 to 100. Built only from things counted in this session:
        known trackers by severity (up to 45), programs that contacted them (15),
        tracker data (15), number of destinations (15), unencrypted web hosts (10).
        """
        with self._lock:
            s = self.stats
            weight = {"critical": 6, "high": 4}
            score = min(45, sum(weight.get(t["severity"], 2) for t in s.tracker_details.values()))
            score += min(15, 3 * sum(1 for a in self.app_stats.values() if a.trackers))
            score += min(15, s.tracker_bytes / (1024 * 1024) * 5)
            score += min(15, len(s.unique_destinations) * 0.1)
            score += min(10, len(s.http_hosts))
            s.privacy_score = float(min(100, score))
            countries: Dict[str, int] = {}
            for d in self.dest_stats.values():
                geo = self.geo_resolver.get_cached(d.get("ip", "")) or d.get("geo")
                d["geo"] = geo
                if geo and geo.located:
                    countries[geo.country] = countries.get(geo.country, 0) + 1
            s.countries = countries
        return self.stats.privacy_score

    def _clock_loop(self, run_id: int):
        last, last_time = self.stats.total_bytes, time.time()
        while self._live(run_id):
            time.sleep(1)
            total, now = self.stats.total_bytes, time.time()
            self._current_bps = max(0, total - last) / max(0.001, now - last_time)
            last, last_time = total, now
            self.update_score()

    # ---- alerts ----
    def _alert(self, key: tuple, level: str, message: str, app: str):
        """Each alert fires once per session, not once per packet."""
        if key in self._alerted:
            return
        self._alerted.add(key)
        alert = {"time": time.time(), "level": level, "message": message, "app": app}
        self.stats.alerts.append(alert)
        if len(self.stats.alerts) > 1000:
            self.stats.alerts = self.stats.alerts[-500:]
        for cb in self._alert_callbacks:
            try:
                cb(alert)
            except Exception:
                pass

    def _check_alerts(self, conn: ConnectionInfo):
        app, host, public = conn.app_name, conn.dst_host, not is_local_ip(conn.remote_ip)
        if conn.is_tracker and conn.tracker_severity == "critical":
            self._alert(("tracker", app, conn.tracker_name), "high",
                        f"Known tracker, rated critical: {conn.tracker_name} ({conn.tracker_company})", app)
        if conn.opens and public and 0 < conn.dst_port < 32768 and conn.dst_port not in COMMON_PORTS:
            self._alert(("port", app, host, conn.dst_port), "info", f"Less common port {conn.dst_port} > {host}", app)
        if conn.opens and public and conn.proto_display == "HTTP":
            self._alert(("http", app, host), "info", f"Port 80, normally unencrypted > {host}", app)
        ending = host.rsplit(".", 1)[-1] if "." in host and not is_ip(host) else ""
        if ending in ABUSED_ENDINGS:
            self._alert(("ending", host), "info", f"Name ends in .{ending}, often used in abuse (not proof): {host}", app)
        if any(len(part) > 50 for part in conn.dns_query.split(".")):
            self._alert(("dns", site_of(conn.dns_query)), "warning",
                        f"Very long DNS name. Can be tunnelling, often harmless: {conn.dns_query[:60]}...", app)
        dest = self.dest_stats.get(host)
        if dest and public and dest["sent"] > 25 * 1024 * 1024:
            self._alert(("upload", host), "warning", f"More than 25 MB sent to {host}", app)
        stats = self.app_stats.get(app)
        if stats and app != "Unknown" and stats.total_bytes_sent > 5 * 1024 * 1024 \
                and stats.total_bytes_sent > stats.total_bytes_recv * 5:
            self._alert(("ratio", app), "warning", f"{app} sent over 5 MB and at least 5 times what it received", app)

    # ---- reading results ----
    @property
    def bandwidth(self) -> float:
        return self._current_bps

    @property
    def capture_mode(self) -> str:
        return self._capture_mode

    @property
    def mode_label(self) -> str:
        return MODE_LABELS.get(self._capture_mode, self._capture_mode.upper())

    def get_recent_connections(self, n: int = 50) -> List[ConnectionInfo]:
        with self._lock:
            return self.connections[-n:]

    def get_top_apps(self, n: int = 20) -> List[AppTrafficStats]:
        with self._lock:
            return sorted(self.app_stats.values(), reverse=True,
                          key=lambda a: (a.total_bytes_sent + a.total_bytes_recv, a.packet_count))[:n]

    def get_top_destinations(self, n: int = 20) -> List[tuple]:
        with self._lock:
            ranked = sorted(self.dest_stats.items(), key=lambda x: (x[1]["bytes"], x[1]["packets"]), reverse=True)
            return [(host, dict(d)) for host, d in ranked[:n]]

    def get_company_data(self) -> dict:
        with self._lock:
            ranked = sorted(self.company_stats.items(), key=lambda x: (x[1]["bytes"], x[1]["connections"]), reverse=True)
            return {name: {"bytes": d["bytes"], "apps": len(d["apps"]), "trackers": d["trackers"],
                           "connections": d["connections"]} for name, d in ranked[:12]}

    def get_phone_home_data(self) -> list:
        """Programs, those contacting known trackers first. No guesswork score."""
        with self._lock:
            rows = [{"app": a.name, "connections": a.packet_count, "destinations": len(a.destinations),
                     "trackers": sorted(a.trackers), "tracker_connections": a.tracker_hits,
                     "tracker_share": 100.0 * a.tracker_hits / max(1, a.packet_count),
                     "bytes": a.total_bytes_sent + a.total_bytes_recv}
                    for a in self.app_stats.values() if a.name != "Unknown"]
        return sorted(rows, key=lambda r: (len(r["trackers"]), r["tracker_share"]), reverse=True)[:20]

    def export_json(self, filepath: str):
        self.update_score()
        view = self.visibility()
        with self._lock:
            s = self.stats
            data = {
                "veil_version": __version__,
                "session": {"start": s.start_time, "duration": self.elapsed, "capture_mode": self._capture_mode,
                            "total_packets": s.total_packets, "total_bytes": s.total_bytes,
                            "exposure_score": s.privacy_score, "enough_to_grade": view["enough"],
                            "limits": view["reason"], "addresses_named": view["named"],
                            "addresses_seen": view["seen"],
                            "addresses_sent_to_ip_api": self.geo_resolver.sent},
                "trackers": [dict(v, name=k, hosts=sorted(v["hosts"]), apps=sorted(v["apps"]))
                             for k, v in sorted(s.tracker_details.items())],
                "possible_trackers_by_name_only": dict(s.possible_trackers),
                "endpoints": sorted(s.unique_endpoints),
                "protocols": dict(s.protocols), "countries": dict(s.countries),
                "companies": self.get_company_data(), "programs": self.get_phone_home_data(),
                "apps": {n: {"bytes_sent": a.total_bytes_sent, "bytes_recv": a.total_bytes_recv,
                             "packets": a.packet_count, "tracker_hits": a.tracker_hits,
                             "destinations": sorted(a.destinations)} for n, a in self.app_stats.items()},
                "connections": [{"time": c.timestamp, "app": c.app_name, "src": f"{c.src_ip}:{c.src_port}",
                                 "dst": f"{c.dst_ip}:{c.dst_port}", "host": c.dst_host, "name_from": c.name_source,
                                 "protocol": c.proto_display, "bytes": c.length,
                                 "tracker": c.tracker_name or None} for c in self.connections[-5000:]],
                "alerts": s.alerts[-100:],
            }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)

    def export_csv(self, filepath: str):
        with self._lock:
            rows = list(self.connections)
        with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(["Timestamp", "App", "PID", "Source IP", "Source Port", "Dest IP", "Dest Port",
                             "Remote Host", "Name From", "Protocol", "Bytes", "Direction", "Is Tracker",
                             "Tracker Name", "Tracker Company", "Country", "City", "Org"])
            for c in rows:
                geo = self.geo_resolver.get_cached(c.remote_ip) or c.geo
                writer.writerow([_cell(v) for v in (
                    datetime.fromtimestamp(c.timestamp).isoformat(), c.app_name, c.app_pid, c.src_ip, c.src_port,
                    c.dst_ip, c.dst_port, c.dst_host, c.name_source, c.proto_display, c.length, c.direction,
                    c.is_tracker, c.tracker_name, c.tracker_company,
                    geo.country if geo else "", geo.city if geo else "", geo.org if geo else "")])


def _cell(value):
    """Stop a spreadsheet from running a captured name as a formula."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value
