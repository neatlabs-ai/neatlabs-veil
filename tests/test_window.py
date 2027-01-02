"""Opens the real window off screen and drives it. Needs PyQt6. Nothing here touches the network."""
import os
import re
import sys
import tempfile
import time
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    from PyQt6.QtCore import QSettings
    from PyQt6.QtWidgets import QApplication, QWidget
    import ui.app as app_module
    from ui import theme
except ImportError as e:
    raise unittest.SkipTest(f"PyQt6 not available: {e}")

from core.geo import GeoInfo  # noqa: E402
from test_veil import engine, out  # noqa: E402


class Window(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        app_module.HAS_WEBENGINE = False

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        settings = QSettings(os.path.join(self.dir.name, "s.ini"), QSettings.Format.IniFormat)
        self.w = app_module.VeilMainWindow(settings=settings)
        e = self.w.engine
        fake = engine()
        e.names, e.process_resolver, e._local_ips, e._capture_mode = (
            fake.names, fake.process_resolver, fake._local_ips, "scapy")
        self.arcs = []
        self.w.globe._js = self.arcs.append
        self.w.show()

    def tearDown(self):
        self.w.close()
        self.w.deleteLater()
        self.app.sendPostedEvents(None, 52)       # 52 is DeferredDelete: really remove the window
        self.app.processEvents()
        self.dir.cleanup()

    def drive(self):
        self.w._draw_packets()
        self.w._show_stats()
        self.app.processEvents()

    def test_safe_defaults(self):
        self.assertFalse(self.w.engine.geo_resolver.enabled)
        self.assertTrue(self.w.ai_analyzer.privacy_mode)

    def test_globe_never_invents_activity(self):
        page = self.w.globe._globe_html()
        self.assertEqual(len(re.findall(r"activateArc", page)), 1)      # defined, and never called by the page
        self.drive()
        self.assertEqual([a for a in self.arcs if "activateArc" in a], [])

    def test_globe_draws_only_what_was_seen(self):
        conn = out("8.8.4.4")
        conn.geo = GeoInfo(ip="8.8.4.4", country_code="US", lat=1, lng=2)
        for _ in range(5):
            self.w._pending.append(conn)
        self.drive()
        self.assertEqual(len([a for a in self.arcs if "activateArc" in a]), 1)

    def test_traffic_shows_and_clears(self):
        e = self.w.engine
        e.names.learn_answer("www.criteo.com", ["8.8.4.4"])
        for _ in range(20):
            e._process_connection(out("8.8.4.4"))
        self.drive()
        self.assertEqual(self.w.tracker_panel.table.item(0, 0).text(), "Criteo")
        self.assertEqual(self.w.conn_table.model.rowCount(), 20)
        self.w._clear_everything()
        self.app.processEvents()
        self.assertEqual(self.w.conn_table.model.rowCount(), 0)
        self.assertNotEqual(self.w.tracker_panel.table.item(0, 0).text(), "Criteo")

    def test_busy_link_stays_responsive(self):
        e = self.w.engine
        for i in range(20000):
            e._process_connection(out(f"8.{i % 200}.4.4"))
        start = time.time()
        self.drive()
        self.assertLess(time.time() - start, 15)
        self.assertEqual(e.stats.total_packets, 20000)

    def test_limited_mode_says_so(self):
        self.w.engine._capture_mode = "psutil_poll"
        self.drive()
        self.assertTrue(self.w.limit_bar.isVisible())
        self.assertIn("LIMITED", self.w.mode_label.text())
        self.assertEqual(self.w.stat_dns._value, "n/a")

    def test_settings_are_remembered(self):
        self.w._set_locations(True)
        self.w.settings.sync()
        again = app_module.VeilMainWindow(settings=self.w.settings)
        self.assertTrue(again.engine.geo_resolver.enabled)
        again.close()

    def test_chat_text_is_not_run_as_html(self):
        self.w.ai_chat._add_user_message("<img src=x>")
        self.w.ai_chat._add_ai_response("## <b>hi</b>\n- **x** <img src=y>")
        self.assertIn("<img src=y>", self.w.ai_chat.chat_display.toPlainText())


class Look(Window):
    """Every window test again in the light look, plus tests of the look itself."""
    def setUp(self):
        super().setUp()
        self.w._set_look("light")

    def tearDown(self):
        super().tearDown()
        theme.apply("dark")

    def test_switch_keeps_the_session(self):
        e = self.w.engine
        for _ in range(20):
            e._process_connection(out("8.8.4.4"))
        self.drive()
        self.w.ai_chat._add_user_message("hello there")
        before = (e.stats.total_packets, self.w.conn_table.model.rowCount(), self.w.ai_chat.chat_display.toPlainText())
        for name in ("dark", "light", "dark", "light"):
            self.w._set_look(name)
            self.drive()
        after = (e.stats.total_packets, self.w.conn_table.model.rowCount(), self.w.ai_chat.chat_display.toPlainText())
        self.assertEqual(before, after)

    def test_look_is_remembered(self):
        again = app_module.VeilMainWindow(settings=self.w.settings)
        self.assertTrue(theme.is_light())
        self.assertIn("DARK", again.look_btn.text())
        again.close()

    def test_dark_comes_back_exactly(self):
        sheets = {}
        for name in ("dark", "light", "dark"):
            self.w._set_look(name)
            sheets.setdefault(name, []).append([w.styleSheet() for w in self.w.findChildren(QWidget)])
        self.assertEqual(*sheets["dark"])
        self.assertNotEqual(sheets["dark"][0], sheets["light"][0])

    def test_light_text_reads_on_white(self):
        sheets = [app_module.theme.app_stylesheet()] + [w.styleSheet() for w in self.w.findChildren(QWidget)]
        found = 0
        for sheet in sheets:
            for value in re.findall(r"(?<![-\w])color:\s*(#[0-9a-f]{6})", sheet):
                rgb = tuple(int(value[i:i + 2], 16) for i in (1, 3, 5))
                if rgb == (255, 255, 255):          # white on the green START button
                    continue
                found += 1
                self.assertGreaterEqual(theme.contrast(rgb, (255, 255, 255)), 4.5, value)
        self.assertGreater(found, 50)

    def test_no_neon_left(self):
        for w in self.w.findChildren(QWidget):
            for neon in ("#00f0ff", "#00ff66", "#ffee00", "#050510"):
                self.assertNotIn(neon, w.styleSheet())


if __name__ == "__main__":
    unittest.main()
