"""Offline tests. Nothing here touches the network."""
import csv
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import names  # noqa: E402
from core.ai_analyzer import AIAnalyzer, PrivacyTranslator  # noqa: E402
from core.geo import GeoInfo, GeoIPResolver  # noqa: E402
from core.ip_intel import IPIntelligence  # noqa: E402
from core.sniffer import ConnectionInfo, SnifferEngine, TrackerDetector, _cell, grade_for  # noqa: E402

ME = "192.168.1.5"


def hello(host, pad=0, records=1):
    """A TLS ClientHello, with optional padding placed before the server name."""
    name = host.encode()
    sni = (len(name) + 3).to_bytes(2, "big") + b"\x00" + len(name).to_bytes(2, "big") + name
    ext = b""
    if pad:
        ext += b"\x00\x15" + pad.to_bytes(2, "big") + b"\x00" * pad
    ext += b"\x00\x00" + len(sni).to_bytes(2, "big") + sni
    body = b"\x03\x03" + b"\x11" * 32 + b"\x20" + b"\x22" * 32 + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += len(ext).to_bytes(2, "big") + ext
    shake = b"\x01" + len(body).to_bytes(3, "big") + body
    size = -(-len(shake) // records)
    return b"".join(b"\x16\x03\x01" + len(shake[i:i + size]).to_bytes(2, "big") + shake[i:i + size]
                    for i in range(0, len(shake), size))


def engine(reverse=lambda ip: ""):
    e = SnifferEngine()
    e._capture_mode = "scapy"
    e._local_ips = {ME, "fd00::5"}
    e._local_checked = time.time()
    e.names._lookup = reverse
    e.process_resolver.resolve = lambda *a: ("chrome.exe", 1)
    return e


def out(ip, port=443, **k):
    k.setdefault("length", 100)
    return ConnectionInfo(timestamp=time.time(), src_ip=ME, src_port=50000, dst_ip=ip, dst_port=port, opens=True, **k)


class Matching(unittest.TestCase):
    def test_ordinary_sites_are_not_trackers(self):
        t = TrackerDetector()
        for host in ("www.microsoft.com", "reddit.com", "www.target.com", "walmart.com", "pinterest.com",
                     "shopping.example.org", "support.report-uri.com", "redcross.org", "", "notcriteo.com"):
            self.assertIsNone(t.check(host), host)

    def test_real_trackers_are(self):
        t = TrackerDetector()
        for host in ("t.co", "www.google-analytics.com", "STATS.G.DOUBLECLICK.NET.", "bat.bing.com"):
            self.assertIsNotNone(t.check(host), host)

    def test_every_listed_tracker_can_match(self):
        t = TrackerDetector()
        for domain in t.trackers:
            self.assertRegex(domain, r"^[a-z0-9.-]+\.[a-z]+$")
            self.assertEqual(t.check("x." + domain)["domain"], domain)

    def test_hint_is_never_a_tracker(self):
        t = TrackerDetector()
        self.assertIsNone(t.check("telemetry.example.com"))
        self.assertEqual(t.possible("telemetry.example.com"), "telemetry")
        self.assertEqual(t.possible("shopping.example.com"), "")
        self.assertEqual(t.possible("metrics.com"), "")

    def test_companies(self):
        for host in ("metadata.example.org", "lawsuit.org", "liveoakbank.com", "snapon.com", "pineapple.com",
                     "google.evil.com", "amazon.xyz"):
            self.assertEqual(names.resolve_company(host), "", host)
        self.assertEqual(names.resolve_company("www.google.co.uk"), "Google")
        self.assertEqual(names.resolve_company("x.s3.amazonaws.com"), "Amazon")

    def test_local_addresses(self):
        for ip in ("192.168.1.1", "172.20.0.1", "10.1.1.1", "127.0.0.1", "fe80::1%eth0", "::1", "224.0.0.251",
                   "255.255.255.255", "fd00::1", "ff02::fb"):
            self.assertTrue(names.is_local_ip(ip), ip)
        for ip in ("172.217.1.1", "172.67.1.1", "8.8.8.8", "2606:4700::1111"):
            self.assertFalse(names.is_local_ip(ip), ip)


class Hello(unittest.TestCase):
    def test_reads_name(self):
        self.assertEqual(names.parse_sni(hello("www.criteo.com")), "www.criteo.com")
        self.assertEqual(names.parse_sni(hello("www.criteo.com", pad=3000, records=3)), "www.criteo.com")

    def test_large_hello_over_several_packets(self):
        data, seq = hello("www.criteo.com", pad=1700), 0xFFFFFF00      # the sequence number wraps round
        parts = [((seq + i) & 0xFFFFFFFF, data[i:i + 1400]) for i in range(0, len(data), 1400)]
        reader = names.HelloReader()
        self.assertEqual([reader.feed(("f",), s, p) for s, p in parts], ["", "www.criteo.com"])
        self.assertFalse(reader._open)

    def test_bad_input_never_raises(self):
        good = hello("www.criteo.com")
        for i in range(len(good)):
            self.assertEqual(names.parse_sni(good[:i]), "")
        for i in range(0, len(good)):
            names.parse_sni(good[:i] + b"\xff" + good[i + 1:])
        names.parse_sni(os.urandom(500))

    def test_rejects_names_that_are_not_names(self):
        self.assertEqual(names.parse_sni(hello("a<b>.com")), "")
        self.assertEqual(names.HelloReader().feed(("f",), 1, hello("cloudflare-ech.com")), "")


class Engine(unittest.TestCase):
    def test_tracker_named_by_dns_answer(self):
        e = engine(reverse=lambda ip: "lga25s81-in-f14.1e100.net")
        e.names.learn_answer("www.google-analytics.com", ["142.250.72.110"])
        e._process_connection(out("142.250.72.110"))
        self.assertEqual(e.stats.trackers_found, {"Google Analytics"})
        self.assertEqual(e.connections[0].name_source, "dns")

    def test_tracker_hidden_behind_first_party_name(self):
        e = engine()
        e.names.learn_answer("metrics.shop.example", ["203.0.113.9"], ["shop.sc.omtrdc.net"])
        e._process_connection(out("203.0.113.9"))
        self.assertIn("hidden behind metrics.shop.example", list(e.stats.trackers_found)[0])

    def test_slow_reverse_lookup_does_not_block(self):
        calls, started, release = [], threading.Event(), threading.Event()

        def stuck(ip):
            calls.append(ip)
            started.set()
            release.wait(30)
            return ""
        e = engine(reverse=stuck)
        e._process_connection(out("8.8.4.4"))
        self.assertTrue(started.wait(10))
        for _ in range(200):                          # all counted while the lookup is still stuck
            e._process_connection(out("8.8.4.4"))
        self.assertEqual((e.stats.total_packets, release.is_set()), (201, False))
        release.set()
        end = time.time() + 10
        while "8.8.4.4" not in e.names._reverse and time.time() < end:
            time.sleep(0.01)
        e._process_connection(out("8.8.4.4"))
        time.sleep(0.2)
        self.assertEqual(calls, ["8.8.4.4"])          # a failure is remembered, and never asked twice

    def test_alerts_fire_once(self):
        e = engine()
        for _ in range(50):
            e._process_connection(out("8.8.4.4", port=6667))
        self.assertEqual(len(e.stats.alerts), 1)

    def test_dns_counted_once(self):
        e = engine()
        e._process_connection(out("192.168.1.1", port=53, protocol="UDP", dns_query="example.com"))
        self.assertEqual(e.stats.total_dns_queries, 1)

    def test_late_name_merges_the_address(self):
        e = engine()
        e._process_connection(out("8.8.4.4"))
        e.names.learn_answer("site.example", ["8.8.4.4"])
        e._process_connection(out("8.8.4.4"))
        self.assertEqual(set(e.dest_stats), {"site.example"})
        self.assertEqual(e.dest_stats["site.example"]["bytes"], 200)
        self.assertEqual(e.stats.unique_destinations, {"site.example"})

    def test_stop_and_start_keeps_data_and_reset_clears(self):
        e = engine()
        e._process_connection(out("8.8.4.4"))
        e._capture_loop = lambda run_id: None
        e.start(); e.stop(); e.start(); e.stop()
        self.assertEqual(e.stats.total_packets, 1)
        e.reset()
        self.assertEqual((e.stats.total_packets, len(e.dest_stats), len(e.connections)), (0, 0, 0))

    def test_no_grade_without_enough_to_see(self):
        e = engine()
        self.assertFalse(e.visibility()["enough"])
        for i in range(300):
            e._process_connection(out(f"8.8.{i % 50}.1"))
        self.assertIn("Only 0 of 50", e.visibility()["reason"])
        for i in range(50):
            e.names.learn_answer(f"s{i}.example", [f"8.8.{i}.1"])
            e._process_connection(ConnectionInfo(src_ip=ME, src_port=6000 + i, dst_ip=f"8.8.{i}.1", dst_port=443))
        self.assertTrue(e.visibility()["enough"])
        e._capture_mode = "psutil_poll"
        self.assertFalse(e.visibility()["enough"])

    def test_grades(self):
        self.assertEqual([grade_for(x) for x in (0, 15.9, 16, 36, 56, 76, 100)], list("AABCDFF"))

    def test_exports(self):
        e = engine()
        e.names.learn_answer("site.example", ["8.8.4.4"])
        e._process_connection(out("8.8.4.4", app_name="=HYPERLINK(1)"))
        with tempfile.TemporaryDirectory() as d:
            j, c = os.path.join(d, "a.json"), os.path.join(d, "a.csv")
            e.export_json(j); e.export_csv(c)
            with open(j, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["session"]["total_packets"], 1)
            with open(c, encoding="utf-8-sig", newline="") as f:
                self.assertEqual(list(csv.reader(f))[1][1], "'=HYPERLINK(1)")
        self.assertEqual(_cell(5), 5)


class Packets(unittest.TestCase):
    """Real packet bytes, built and read back with scapy."""
    def setUp(self):
        try:
            from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, IPv6, Ether
        except ImportError:
            self.skipTest("scapy not installed")
        self.s = NS(DNS=DNS, DNSQR=DNSQR, DNSRR=DNSRR, IP=IP, TCP=TCP, UDP=UDP, IPv6=IPv6, Ether=Ether)
        self.e = engine()

    def feed(self, pkt):
        conn = self.e.read_packet(self.s.Ether(bytes(
            self.s.Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / pkt)))
        if conn:
            self.e._process_connection(conn)
        return conn

    def test_dns_then_connection_ipv4_and_ipv6(self):
        s = self.s
        q = s.DNSQR(qname="www.shop.example")
        self.feed(s.IP(src=ME, dst="192.168.1.1") / s.UDP(sport=5555, dport=53) / s.DNS(rd=1, qd=q))
        answers = (s.DNSRR(rrname="www.shop.example", type="CNAME", rdata="x.criteo.com")
                   / s.DNSRR(rrname="x.criteo.com", type="A", rdata="203.0.113.7")
                   / s.DNSRR(rrname="x.criteo.com", type="AAAA", rdata="2606:4700::7"))
        self.feed(s.IP(src="192.168.1.1", dst=ME) / s.UDP(sport=53, dport=5555)
                  / s.DNS(qr=1, qd=q, an=answers, ancount=3))
        four = self.feed(s.IP(src=ME, dst="203.0.113.7") / s.TCP(sport=4000, dport=443, flags="S"))
        six = self.feed(s.IPv6(src="fd00::5", dst="2606:4700::7") / s.TCP(sport=4001, dport=443, flags="S"))
        for conn in (four, six):
            self.assertEqual(conn.dst_host, "www.shop.example")
            self.assertTrue(conn.is_tracker)
        self.assertEqual(self.e.stats.total_dns_queries, 1)
        self.assertEqual(self.e.stats.total_sessions, 2)

    def test_sni_wins_over_a_shared_address(self):
        s = self.s
        self.e.names.learn_answer("other.example", ["203.0.113.8"])
        ip = s.IP(src=ME, dst="203.0.113.8")
        data = hello("cdn.taboola.com", pad=1700)
        self.feed(ip / s.TCP(sport=4002, dport=443, flags="S", seq=99))
        self.feed(ip / s.TCP(sport=4002, dport=443, flags="A", seq=100) / data[:1400])
        last = self.feed(ip / s.TCP(sport=4002, dport=443, flags="PA", seq=1500) / data[1400:])
        self.assertEqual((last.dst_host, last.name_source, last.tracker_name), ("cdn.taboola.com", "sni", "Taboola"))
        reply = self.feed(s.IP(src="203.0.113.8", dst=ME) / s.TCP(sport=443, dport=4002, flags="A"))
        self.assertEqual((reply.dst_host, reply.direction), ("cdn.taboola.com", "IN"))

    def test_quic_is_named_as_such(self):
        s = self.s
        conn = self.feed(s.IP(src=ME, dst="8.8.4.4") / s.UDP(sport=4003, dport=443) / b"x")
        self.assertEqual(conn.proto_display, "QUIC")


class Locations(unittest.TestCase):
    def test_off_sends_nothing(self):
        sent = []
        g = GeoIPResolver(fetch=lambda ips: sent.append(ips) or [])
        g.resolve("8.8.4.4")
        self.assertEqual((g.step(), sent, g.sent), (0, [], 0))

    def test_on_sends_public_addresses_once(self):
        sent = []

        def fetch(ips):
            sent.extend(ips)
            return [{"status": "success", "query": ip, "countryCode": "US", "country": "United States", "city": "X",
                     "lat": 1, "lon": 2, "org": "Y"} for ip in ips]
        g = GeoIPResolver(fetch=fetch)
        g._work = lambda: None
        g.set_enabled(True)
        for ip in ("8.8.4.4", "192.168.1.9", "8.8.4.4", "fe80::1"):
            g.resolve(ip)
        g.step()
        self.assertEqual(sent, ["8.8.4.4"])
        self.assertTrue(g.resolve("8.8.4.4").located)
        self.assertEqual(len(g.take_new()), 1)

    def test_failed_lookup_is_reported_not_scored(self):
        def fail(ip):
            raise OSError("no")
        counted = []
        intel = IPIntelligence(fetch=fail)
        intel._on_send = lambda: counted.append(1)
        intel.lookup("8.8.4.4")
        end = time.time() + 10
        while intel.get_cached("8.8.4.4").status == "pending" and time.time() < end:
            time.sleep(0.01)
        self.assertEqual(intel.get_cached("8.8.4.4").status, "failed")
        self.assertEqual(intel.lookup("172.20.1.1").status, "local")
        self.assertEqual(len(counted), 1)


class Privacy(unittest.TestCase):
    PRIVATE = ("secret-clinic-portal", "randys-nas", "my-bank", "TaxReturn2026", "my-company", "203.0.113.9",
               "2600:1f18::1", "hidden-query")

    def setUp(self):
        self.e = e = engine()
        for i, host in enumerate(("secret-clinic-portal.example", "my-bank.example", "my-company.sharepoint.com",
                                  "randys-nas")):
            e.names.learn_answer(host, [f"8.8.4.{i}"])
            e._process_connection(out(f"8.8.4.{i}", app_name="TaxReturn2026.exe"))
        e.names.learn_answer("metrics.my-bank.example", ["9.9.9.9"], ["bank.sc.omtrdc.net"])
        e._process_connection(out("9.9.9.9", app_name="chrome.exe"))
        e._process_connection(out("203.0.113.9", port=6667))
        e._process_connection(out("2600:1f18::1"))
        e._process_connection(out("192.168.1.1", port=53, protocol="UDP", dns_query="hidden-query.example"))
        e.dest_stats["my-bank.example"]["geo"] = GeoInfo(city="Smalltown", country="United States", country_code="US",
                                                         org="Smalltown Clinic")
        self.sent = []
        self.ai = AIAnalyzer()
        self.ai.api_key, self.ai._available = "x", True

        def create(**k):
            self.sent.append(json.dumps(k))
            return NS(choices=[NS(message=NS(content="Look at [HOST_1] and [APP_1]."))])
        self.ai._client = NS(chat=NS(completions=NS(create=create)))

    def run_all(self):
        done = []
        calls = [self.ai.analyze_traffic_summary, self.ai.analyze_tracker_intelligence, self.ai.analyze_anomalies,
                 self.ai.generate_executive_brief, self.ai.generate_firewall_rules]
        for call in calls:
            call(self.e, callback=done.append)
        self.ai.chat(self.e, "Why does TaxReturn2026.exe talk to my-bank.example and 203.0.113.9?",
                     callback=done.append)
        for t in threading.enumerate():
            if t is not threading.current_thread() and "_run" in t.name:
                t.join(5)
        end = time.time() + 30
        while len(done) < 6 and time.time() < end:
            time.sleep(0.02)
        self.assertEqual(len(done), 6)
        return done

    def test_on_by_default_and_covers_every_feature(self):
        self.assertTrue(self.ai.privacy_mode)
        answers = self.run_all()
        self.assertEqual(len(self.sent), 6)
        for text in self.sent:
            for word in self.PRIVATE + ("Smalltown",):
                self.assertNotIn(word.lower(), text.lower())
        joined = " ".join(self.sent)
        self.assertIn("Adobe", joined)                 # trackers stay visible
        self.assertIn("sharepoint.com", joined)
        self.assertIn("chrome.exe", joined)
        self.assertNotIn("[HOST_1]", answers[0])       # real names come back on this computer
        self.assertIn("TaxReturn2026.exe", answers[0])

    def test_off_sends_real_names(self):
        self.ai.set_privacy_mode(False)
        self.run_all()
        self.assertIn("my-bank", " ".join(self.sent))

    def test_overlapping_addresses(self):
        t = PrivacyTranslator()
        text = t.translate("1.2.3.4 and 1.2.3.45, [2001:db8::1]:443, ::1, fe80::1%eth0, 10:42:07, v4.0.0")
        for bad in ("1.2.3.4", "2001:db8", "fe80"):
            self.assertNotIn(bad, text)
        self.assertEqual(len(set(names_in(text, "ADDRESS"))), 2)
        self.assertIn("10:42:07", text)

    def test_restore_round_trip(self):
        t = PrivacyTranslator()
        text = "my-co.sharepoint.com, a.example, a.example.org, 9.9.9.9, me@home.example"
        self.assertEqual(t.restore(t.translate(text)), text)

    def test_report_escapes_and_tells_the_truth(self):
        self.e.app_stats["chrome.exe"].name = "<script>x</script>"
        html = self.ai.generate_html_report(self.e)
        self.assertNotIn("<script>", html)
        self.assertNotIn("No data was transmitted externally", html)
        self.assertIn("NOT GRADED", html)
        self.assertIn("No addresses were sent to ip-api.com", html)
        self.e.geo_resolver.sent = 3
        self.assertIn("3 address lookup(s) were sent to ip-api.com", self.ai.generate_html_report(self.e))


def names_in(text, kind):
    import re
    return re.findall(r"\[" + kind + r"_\d+\]", text)


if __name__ == "__main__":
    unittest.main()
