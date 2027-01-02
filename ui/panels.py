"""
VEIL Advanced UI Panels
AI Analysis, IP Intelligence, Connection Timeline, Threat Intel, and more.
"""

import html as html_lib
import time
import logging
from datetime import datetime
from functools import partial

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QTextEdit, QLineEdit, QComboBox, QTabWidget,
    QTableWidget, QTableWidgetItem, QHeaderView, QListWidget,
    QListWidgetItem, QAbstractItemView, QSplitter, QGroupBox,
    QProgressBar, QCheckBox, QPlainTextEdit, QSizePolicy,
    QInputDialog, QMessageBox, QScrollArea,
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QTextCursor

from ui import theme
from ui.styles import Colors

logger = logging.getLogger("veil.panels")


# ---------------------------------------------------------------------------
# AI Chat Panel — Interactive Analysis
# ---------------------------------------------------------------------------

class AIChatPanel(QFrame):
    """Interactive AI analysis chat interface with enhanced readability."""

    analysis_requested = pyqtSignal(str, str)  # (type, context)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setProperty("class", "CyberPanel")
        self._ai_analyzer = None
        self._engine = None
        self._shown = []
        self._chat_history = []  # Store raw text for export

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Header
        header = QFrame()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(12, 8, 12, 8)

        title = QLabel("VEIL AI")
        theme.set_style(title, f"font-size: 10px; font-weight: bold; letter-spacing: 3px; "
                           f"color: {Colors.TEXT_MID}; background: transparent;")
        header_layout.addWidget(title)
        header_layout.addStretch()

        # Export button
        self.export_btn = QPushButton("EXPORT")
        self.export_btn.setFixedHeight(24)
        self.export_btn.setFixedWidth(70)
        theme.set_style(self.export_btn, 
            f"font-size: 8px; font-weight: bold; letter-spacing: 2px; "
            f"background: rgba(255,0,170,0.08); border: 1px solid rgba(255,0,170,0.3); "
            f"color: {Colors.MAGENTA}; padding: 2px 8px;")
        self.export_btn.clicked.connect(self._export_chat)
        header_layout.addWidget(self.export_btn)

        self.status_label = QLabel("\u25cf READY")
        theme.set_style(self.status_label, f"font-size: 10px; color: {Colors.GREEN}; background: transparent; margin-left: 8px;")
        header_layout.addWidget(self.status_label)

        self.model_label = QLabel("")
        theme.set_style(self.model_label, f"font-size: 9px; letter-spacing: 2px; "
                                       f"color: {Colors.TEXT_DIM}; background: transparent; margin-left: 12px;")
        header_layout.addWidget(self.model_label)

        theme.set_style(header, f"border-bottom: 1px solid {Colors.BORDER};")
        layout.addWidget(header)

        # Quick action buttons
        actions_frame = QFrame()
        actions_layout = QHBoxLayout(actions_frame)
        actions_layout.setContentsMargins(8, 6, 8, 6)
        actions_layout.setSpacing(4)

        btn_style_base = (
            "font-size: 9px; font-weight: bold; letter-spacing: 0px; "
            "padding: 5px 4px; border-radius: 2px; min-height: 22px; "
        )

        self.btn_summary = QPushButton("\u26a1 FULL ANALYSIS")
        theme.set_style(self.btn_summary, 
            btn_style_base + f"background: rgba(0,240,255,0.1); border: 1px solid rgba(0,240,255,0.3); color: {Colors.CYAN};")
        self.btn_summary.clicked.connect(self._run_summary)
        actions_layout.addWidget(self.btn_summary)

        self.btn_trackers = QPushButton("\U0001f50d TRACKER INTEL")
        theme.set_style(self.btn_trackers, 
            btn_style_base + f"background: rgba(255,51,68,0.08); border: 1px solid rgba(255,51,68,0.3); color: {Colors.RED};")
        self.btn_trackers.clicked.connect(self._run_tracker_intel)
        actions_layout.addWidget(self.btn_trackers)

        self.btn_anomalies = QPushButton("\u26a0 ANOMALIES")
        theme.set_style(self.btn_anomalies, 
            btn_style_base + f"background: rgba(255,136,0,0.08); border: 1px solid rgba(255,136,0,0.3); color: {Colors.ORANGE};")
        self.btn_anomalies.clicked.connect(self._run_anomaly)
        actions_layout.addWidget(self.btn_anomalies)

        self.btn_brief = QPushButton("\U0001f4cb EXEC BRIEF")
        theme.set_style(self.btn_brief, 
            btn_style_base + f"background: rgba(0,255,102,0.08); border: 1px solid rgba(0,255,102,0.3); color: {Colors.GREEN};")
        self.btn_brief.clicked.connect(self._run_brief)
        actions_layout.addWidget(self.btn_brief)

        self.btn_firewall = QPushButton("\U0001f6e1 BLOCK RULES")
        theme.set_style(self.btn_firewall, 
            btn_style_base + f"background: rgba(170,68,255,0.08); border: 1px solid rgba(170,68,255,0.3); color: {Colors.PURPLE};")
        self.btn_firewall.clicked.connect(self._run_firewall)
        actions_layout.addWidget(self.btn_firewall)

        theme.set_style(actions_frame, f"border-bottom: 1px solid {Colors.BORDER};")
        layout.addWidget(actions_frame)

        # Chat display area — optimized for readability
        self.chat_display = QTextEdit()
        self.chat_display.setReadOnly(True)
        theme.set_style(self.chat_display, 
            "font-size: 13px; border: none; background: rgba(3,3,12,0.6); "
            "color: rgba(255,255,255,0.9); padding: 16px; "
            "selection-background-color: rgba(0,240,255,0.2); "
            "line-height: 160%;"
        )
        self.chat_display.setPlaceholderText(
            "VEIL AI is ready. Click an analysis button above or ask a question below.\n\n"
            "Try:\n"
            "  \u2022 'Which apps contact the most trackers?'\n"
            "  \u2022 'What is Chrome doing on my network?'\n"
            "  \u2022 'Are there any suspicious connections?'\n"
            "  \u2022 'Generate a privacy report'\n"
            "  \u2022 'What should I block?'"
        )
        layout.addWidget(self.chat_display, stretch=1)

        # Input area
        input_frame = QFrame()
        input_layout = QHBoxLayout(input_frame)
        input_layout.setContentsMargins(8, 6, 8, 6)
        input_layout.setSpacing(6)

        self.chat_input = QLineEdit()
        self.chat_input.setPlaceholderText("Ask VEIL AI about your network traffic...")
        self.chat_input.setFixedHeight(34)
        theme.set_style(self.chat_input, 
            f"font-size: 13px; padding: 4px 12px; "
            f"background: rgba(0,240,255,0.04); "
            f"border: 1px solid rgba(0,240,255,0.2); color: #ffffff;"
        )
        self.chat_input.returnPressed.connect(self._send_chat)
        input_layout.addWidget(self.chat_input)

        self.send_btn = QPushButton("SEND")
        self.send_btn.setFixedWidth(70)
        self.send_btn.setFixedHeight(34)
        theme.set_style(self.send_btn, 
            f"font-size: 10px; font-weight: bold; letter-spacing: 2px; "
            f"background: rgba(0,240,255,0.15); border: 1px solid {Colors.CYAN}; "
            f"color: {Colors.CYAN};")
        self.send_btn.clicked.connect(self._send_chat)
        input_layout.addWidget(self.send_btn)

        theme.set_style(input_frame, f"border-top: 1px solid {Colors.BORDER};")
        layout.addWidget(input_frame)

        # Welcome message
        self._add_system_message(
            "Press START at the top left to begin. VEIL works without AI.\n\n"
            "To use the AI buttons, add your own key: AI menu, Set API Key. Privacy Mode is on by default, and "
            "AI menu, Show What the AI Would Receive lets you check first."
        )

    def set_analyzer(self, ai_analyzer, engine):
        """Connect the AI analyzer and sniffer engine."""
        self._ai_analyzer = ai_analyzer
        self._engine = engine

        if ai_analyzer and ai_analyzer.is_available:
            self.status_label.setText("\u25cf READY")
            theme.set_style(self.status_label, f"font-size: 10px; color: {Colors.GREEN}; background: transparent;")
            self.model_label.setText(ai_analyzer.model.upper())
        else:
            self.status_label.setText("\u25cf NO API KEY")
            theme.set_style(self.status_label, f"font-size: 10px; color: {Colors.ORANGE}; background: transparent;")
            self.model_label.setText("SET KEY IN AI MENU")

    def _show(self, html: str):
        self._shown.append(html)
        self._shown = self._shown[-400:]
        self.chat_display.append(theme.css(html))

    def redraw(self):
        """Draw the conversation again after a change of look."""
        self.chat_display.clear()
        for html in self._shown:
            self.chat_display.append(theme.css(html))

    def _add_system_message(self, text: str):
        self._show(
            f'<div style="color: {Colors.CYAN}; margin: 12px 0; padding: 10px 14px; '
            f'border-left: 3px solid {Colors.CYAN}; font-family: Consolas, monospace; font-size: 13px;">'
            f'<b style="color: {Colors.CYAN}; font-size: 11px; letter-spacing: 2px;">[ VEIL AI ]</b><br><br>'
            f'{html_lib.escape(text).replace(chr(10), "<br>")}</div>'
        )

    def _add_user_message(self, text: str):
        self._show(
            f'<div style="color: rgba(255,255,255,0.95); margin: 12px 0; padding: 10px 14px; '
            f'border-left: 3px solid {Colors.GREEN}; font-family: Consolas, monospace; font-size: 13px;">'
            f'<b style="color: {Colors.GREEN}; font-size: 11px; letter-spacing: 2px;">[ YOU ]</b><br><br>{html_lib.escape(text)}</div>'
        )

    def _add_ai_response(self, text: str):
        """Format and display AI response with rich markdown rendering."""
        import re

        # Store raw text for export
        self._chat_history.append({"role": "ai", "text": text, "time": time.time()})

        # Enhanced markdown → HTML conversion
        lines = html_lib.escape(text).split("\n")
        html_lines = []
        in_list = False

        for line in lines:
            stripped = line.strip()

            # Headers: ## Title
            if stripped.startswith("## "):
                if in_list:
                    html_lines.append("</div>")
                    in_list = False
                title_text = stripped[3:]
                html_lines.append(
                    f'<div style="color: #00f0ff; font-size: 15px; font-weight: bold; '
                    f'margin: 18px 0 8px 0; padding: 6px 0; '
                    f'border-bottom: 1px solid rgba(0,240,255,0.15);">'
                    f'\u25b8 {title_text}</div>')
                continue

            # Sub-headers: ### or bold lines
            if stripped.startswith("### "):
                html_lines.append(
                    f'<div style="color: #ff00aa; font-size: 13px; font-weight: bold; '
                    f'margin: 12px 0 6px 0;">{stripped[4:]}</div>')
                continue

            # Bullet points
            if stripped.startswith("- ") or stripped.startswith("* ") or stripped.startswith("\u2022 "):
                if not in_list:
                    html_lines.append('<div style="margin: 4px 0 4px 12px;">')
                    in_list = True
                bullet_text = stripped[2:]
                # Bold within bullets: **text**
                bullet_text = re.sub(r'\*\*(.+?)\*\*', r'<b style="color: #ffffff;">\1</b>', bullet_text)
                html_lines.append(
                    f'<div style="margin: 3px 0; padding: 2px 0;">'
                    f'<span style="color: #00f0ff;">\u2022</span> {bullet_text}</div>')
                continue

            # Numbered lists
            if re.match(r'^\d+\.\s', stripped):
                num_text = re.sub(r'^(\d+)\.\s', r'<b style="color: #00f0ff;">\1.</b> ', stripped)
                num_text = re.sub(r'\*\*(.+?)\*\*', r'<b style="color: #ffffff;">\1</b>', num_text)
                html_lines.append(f'<div style="margin: 4px 0 4px 8px;">{num_text}</div>')
                continue

            if in_list and not stripped:
                html_lines.append("</div>")
                in_list = False

            # Regular text with bold
            if stripped:
                line_html = re.sub(r'\*\*(.+?)\*\*', r'<b style="color: #ffffff;">\1</b>', stripped)
                html_lines.append(f'<div style="margin: 4px 0;">{line_html}</div>')
            else:
                html_lines.append('<div style="height: 8px;"></div>')

        if in_list:
            html_lines.append("</div>")

        html = "\n".join(html_lines)

        model_name = self._ai_analyzer.model.upper() if self._ai_analyzer else ""
        self._show(
            f'<div style="color: rgba(255,255,255,0.9); margin: 16px 0; padding: 16px; '
            f'background: rgba(0,240,255,0.02); border-left: 3px solid {Colors.MAGENTA}; '
            f'border-radius: 0 4px 4px 0; font-family: Consolas, monospace; '
            f'font-size: 13px; line-height: 170%;">'
            f'<b style="color: {Colors.MAGENTA}; font-size: 11px; letter-spacing: 2px;">'
            f'[ VEIL AI \u2014 {model_name} ]</b>'
            f'<div style="height: 10px;"></div>'
            f'{html}</div>'
        )
        # Scroll to bottom
        cursor = self.chat_display.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        self.chat_display.setTextCursor(cursor)

    def _export_chat(self):
        """Export AI analysis chat as styled HTML report."""
        from PyQt6.QtWidgets import QFileDialog
        from datetime import datetime as dt

        filepath, _ = QFileDialog.getSaveFileName(
            self, "Export AI Analysis",
            f"veil_ai_analysis_{dt.now().strftime('%Y%m%d_%H%M%S')}.html",
            "HTML Files (*.html);;Text Files (*.txt)")
        if not filepath:
            return

        if filepath.endswith(".txt"):
            # Plain text export
            content = []
            for entry in self._chat_history:
                ts = dt.fromtimestamp(entry["time"]).strftime("%Y-%m-%d %H:%M:%S")
                role = "VEIL AI" if entry["role"] == "ai" else "USER"
                content.append(f"[{ts}] {role}:\n{entry['text']}\n{'='*60}\n")
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(f"VEIL AI Analysis Report\nGenerated: {dt.now().strftime('%Y-%m-%d %H:%M:%S')}\n{'='*60}\n\n")
                f.writelines(content)
        else:
            # Styled HTML export
            entries_html = ""
            for entry in self._chat_history:
                ts = dt.fromtimestamp(entry["time"]).strftime("%H:%M:%S")
                safe = html_lib.escape(entry["text"])
                if entry["role"] == "ai":
                    color = "#ff00aa"
                    label = "VEIL AI"
                    text = safe.replace("\n", "<br>").replace("## ", "<h3 style='color:#00f0ff;margin:12px 0 6px;'>").replace("- ", "<br>&bull; ")
                else:
                    color = "#00ff66"
                    label = "YOU"
                    text = safe.replace("\n", "<br>")
                entries_html += (
                    f'<div style="margin:16px 0;padding:16px;border-left:3px solid {color};'
                    f'background:rgba(255,255,255,0.02);border-radius:0 4px 4px 0;">'
                    f'<div style="color:{color};font-size:11px;font-weight:bold;letter-spacing:2px;margin-bottom:8px;">'
                    f'[{ts}] {label}</div>'
                    f'<div style="color:rgba(255,255,255,0.9);font-size:14px;line-height:170%;">{text}</div></div>')

            html = (
                f'<!DOCTYPE html><html><head><meta charset="UTF-8"><title>VEIL AI Analysis</title>'
                f'<style>*{{margin:0;padding:0;box-sizing:border-box;}}'
                f'body{{background:#0a0a1a;color:#c0d0e0;font-family:Consolas,monospace;padding:40px;max-width:900px;margin:0 auto;}}'
                f'h1{{color:#00f0ff;font-size:24px;letter-spacing:4px;border-bottom:2px solid rgba(0,240,255,0.3);padding-bottom:12px;margin-bottom:8px;}}'
                f'.sub{{color:#667;font-size:11px;letter-spacing:2px;margin-bottom:24px;}}'
                f'h3{{color:#00f0ff;font-size:16px;margin:12px 0 6px;}}'
                f'.footer{{margin-top:40px;padding-top:16px;border-top:1px solid rgba(0,240,255,0.12);color:#445;font-size:11px;text-align:center;}}'
                f'</style></head><body>'
                f'<h1>&#9670; VEIL AI ANALYSIS</h1>'
                f'<div class="sub">Generated {dt.now().strftime("%Y-%m-%d %H:%M:%S")} &mdash; {len(self._chat_history)} entries</div>'
                f'{entries_html}'
                f'<div class="footer">VEIL &mdash; Network Traffic Exposer &mdash; NEATLABS&trade;</div>'
                f'</body></html>')
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(theme.css(html))

        self._add_system_message(f"Analysis exported to:\n{filepath}")

    def _set_loading(self, loading: bool):
        self.send_btn.setEnabled(not loading)
        self.btn_summary.setEnabled(not loading)
        self.btn_trackers.setEnabled(not loading)
        self.btn_anomalies.setEnabled(not loading)
        self.btn_brief.setEnabled(not loading)
        self.btn_firewall.setEnabled(not loading)
        if loading:
            self.status_label.setText("\u25cf ANALYZING...")
            theme.set_style(self.status_label, f"font-size: 10px; color: {Colors.YELLOW}; background: transparent;")
        else:
            self.status_label.setText("\u25cf READY")
            theme.set_style(self.status_label, f"font-size: 10px; color: {Colors.GREEN}; background: transparent;")

    def _check_ready(self) -> bool:
        if not self._ai_analyzer or not self._ai_analyzer.is_available:
            self._add_system_message(
                "\u26a0 The AI features need your own API key (OpenAI or Anthropic).\n\n"
                "  AI menu \u2192 Set API Key\n\n"
                "Everything else in VEIL works without one."
            )
            return False
        if not self._engine or not self._engine.stats.total_packets:
            self._add_system_message("\u26a0 No traffic data captured yet. Start capture first.")
            return False
        return True

    def _send_chat(self):
        text = self.chat_input.text().strip()
        if not text:
            return
        self.chat_input.clear()

        if not self._check_ready():
            return

        self._add_user_message(text)
        self._chat_history.append({"role": "user", "text": text, "time": time.time()})
        self._set_loading(True)

        def on_response(result):
            self._add_ai_response(result)
            self._set_loading(False)

        self._ai_analyzer.chat(self._engine, text, callback=on_response)

    def _run_summary(self):
        if not self._check_ready(): return
        self._add_system_message("Running full traffic analysis...")
        self._set_loading(True)

        def on_result(result):
            self._add_ai_response(result)
            self._set_loading(False)
        self._ai_analyzer.analyze_traffic_summary(self._engine, callback=on_result)

    def _run_tracker_intel(self):
        if not self._check_ready(): return
        self._add_system_message("Generating tracker intelligence report...")
        self._set_loading(True)

        def on_result(result):
            self._add_ai_response(result)
            self._set_loading(False)
        self._ai_analyzer.analyze_tracker_intelligence(self._engine, callback=on_result)

    def _run_anomaly(self):
        if not self._check_ready(): return
        self._add_system_message("Scanning for network anomalies...")
        self._set_loading(True)

        def on_result(result):
            self._add_ai_response(result)
            self._set_loading(False)
        self._ai_analyzer.analyze_anomalies(self._engine, callback=on_result)

    def _run_brief(self):
        if not self._check_ready(): return
        self._add_system_message("Generating executive privacy brief...")
        self._set_loading(True)

        def on_result(result):
            self._add_ai_response(result)
            self._set_loading(False)
        self._ai_analyzer.generate_executive_brief(self._engine, callback=on_result)

    def _run_firewall(self):
        if not self._check_ready(): return
        self._add_system_message("Generating firewall & blocking rules...")
        self._set_loading(True)

        def on_result(result):
            self._add_ai_response(result)
            self._set_loading(False)
        self._ai_analyzer.generate_firewall_rules(self._engine, callback=on_result)


# ---------------------------------------------------------------------------
# IP Intelligence Panel
# ---------------------------------------------------------------------------

class IPIntelPanel(QFrame):
    """IP reputation and intelligence lookup panel."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setProperty("class", "CyberPanel")
        self._ip_intel = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Header
        header = QFrame()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(12, 8, 12, 8)
        title = QLabel("ADDRESS LOOKUP")
        theme.set_style(title, f"font-size: 10px; font-weight: bold; letter-spacing: 3px; "
                           f"color: {Colors.TEXT_MID}; background: transparent;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        theme.set_style(header, f"border-bottom: 1px solid {Colors.BORDER};")
        layout.addWidget(header)

        # Lookup bar
        lookup_frame = QFrame()
        lookup_layout = QHBoxLayout(lookup_frame)
        lookup_layout.setContentsMargins(8, 6, 8, 6)
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("IP address. LOOKUP sends it to ip-api.com, unencrypted.")
        self.ip_input.setFixedHeight(30)
        self.ip_input.returnPressed.connect(self._do_lookup)
        lookup_layout.addWidget(self.ip_input)

        lookup_btn = QPushButton("LOOKUP")
        lookup_btn.setFixedWidth(80)
        lookup_btn.setFixedHeight(30)
        lookup_btn.clicked.connect(self._do_lookup)
        lookup_layout.addWidget(lookup_btn)
        layout.addWidget(lookup_frame)

        # Results table
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(2)
        self.results_table.setHorizontalHeaderLabels(["Property", "Value"])
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.setShowGrid(False)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.horizontalHeader().setStretchLastSection(True)
        self.results_table.setColumnWidth(0, 140)
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        layout.addWidget(self.results_table)

    def set_intel(self, ip_intel):
        self._ip_intel = ip_intel

    def _do_lookup(self):
        ip = self.ip_input.text().strip()
        if not ip or not self._ip_intel:
            return

        self._rep = self._ip_intel.lookup(ip)
        self._polls = 0
        self._display_result()

    def _display_result(self):
        rep = self._rep
        if rep.status == "pending":
            self._polls += 1
            if self._polls < 25:
                QTimer.singleShot(300, self._display_result)
            data = [("IP Address", rep.ip), ("Status", "Looking it up...")]
        elif rep.status == "failed":
            data = [("IP Address", rep.ip), ("Status", "No result"), ("Reason", rep.error)]
        elif rep.status == "local":
            data = [("IP Address", rep.ip), ("Status", "Private address on your own network. Nothing was sent.")]
        else:
            data = [
                ("IP Address", rep.ip),
                ("Organization", rep.org or "Unknown"),
                ("ISP", rep.isp or "Unknown"),
                ("ASN", rep.asn or "Unknown"),
                ("Country", rep.country or "Unknown"),
                ("City", rep.city or "Unknown"),
                ("Proxy, VPN or Tor", "\u26a0 YES, says ip-api.com" if rep.is_proxy else "Not flagged by ip-api.com"),
                ("Hosting company", "Yes" if rep.is_datacenter else "Not flagged by ip-api.com"),
            ]

        self.results_table.setRowCount(len(data))
        for row, (prop, val) in enumerate(data):
            prop_item = QTableWidgetItem(prop)
            theme.paint_item(prop_item, Colors.MID_SOLID)
            val_item = QTableWidgetItem(str(val))

            # Color by risk
            if "YES" in str(val) or "critical" in str(val).lower():
                theme.paint_item(val_item, Colors.RED)

            self.results_table.setItem(row, 0, prop_item)
            self.results_table.setItem(row, 1, val_item)


# ---------------------------------------------------------------------------
# Connection Timeline Widget
# ---------------------------------------------------------------------------

class ConnectionTimeline(QFrame):
    """Visual timeline of connections over time — ASCII-art style bandwidth graph."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setProperty("class", "CyberPanel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        header = QFrame()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(12, 8, 12, 8)
        title = QLabel("NETWORK TIMELINE")
        theme.set_style(title, f"font-size: 10px; font-weight: bold; letter-spacing: 3px; "
                           f"color: {Colors.TEXT_MID}; background: transparent;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        self.time_label = QLabel("")
        theme.set_style(self.time_label, f"font-size: 10px; color: {Colors.CYAN}; background: transparent;")
        header_layout.addWidget(self.time_label)
        theme.set_style(header, f"border-bottom: 1px solid {Colors.BORDER};")
        layout.addWidget(header)

        self.display = QPlainTextEdit()
        self.display.setReadOnly(True)
        self.display.setMaximumBlockCount(120)
        theme.set_style(self.display, 
            "font-size: 10px; font-family: 'Courier New', monospace; "
            "border: none; background: transparent; "
            f"color: {Colors.CYAN}; padding: 4px 8px; line-height: 1.2;"
        )
        layout.addWidget(self.display)

        self._history = []
        self._max_points = 60

    def add_datapoint(self, packets_per_sec: int, bandwidth_bps: float,
                      tracker_pps: int = 0):
        """Add a timeline datapoint."""
        self._history.append({
            "time": time.time(),
            "pps": packets_per_sec,
            "bps": bandwidth_bps,
            "trackers": tracker_pps,
        })
        if len(self._history) > self._max_points:
            self._history = self._history[-self._max_points:]

        self._render()

    def _render(self):
        """Render ASCII bandwidth graph."""
        if len(self._history) < 2:
            return

        max_bps = max(d["bps"] for d in self._history) or 1
        height = 12
        width = min(len(self._history), self._max_points)

        lines = []
        # Header
        bps_label = f"{max_bps/1024:.0f} KB/s" if max_bps < 1048576 else f"{max_bps/1048576:.1f} MB/s"
        lines.append(f"  ┌{'─' * width}┐ {bps_label}")

        # Graph rows
        for row in range(height, 0, -1):
            threshold = (row / height) * max_bps
            line = "  │"
            for dp in self._history[-width:]:
                if dp["bps"] >= threshold:
                    if dp["trackers"] > 0:
                        line += "█"  # Tracker traffic
                    else:
                        line += "▓"  # Normal traffic
                elif dp["bps"] >= threshold * 0.7:
                    line += "▒"
                elif dp["bps"] >= threshold * 0.3:
                    line += "░"
                else:
                    line += " "
            line += "│"
            lines.append(line)

        lines.append(f"  └{'─' * width}┘")

        # Time axis
        if self._history:
            start = datetime.fromtimestamp(self._history[0]["time"]).strftime("%H:%M:%S")
            end = datetime.fromtimestamp(self._history[-1]["time"]).strftime("%H:%M:%S")
            lines.append(f"   {start}{' ' * max(0, width - 17)}{end}")

        self.display.setPlainText("\n".join(lines))
        self.time_label.setText(f"{len(self._history)} samples")


# ---------------------------------------------------------------------------
# Destination Heatmap Table
# ---------------------------------------------------------------------------

class DestinationHeatmap(QFrame):
    """Destination analysis with risk heatmap coloring."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setProperty("class", "CyberPanel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        header = QFrame()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(12, 8, 12, 8)
        title = QLabel("DESTINATION INTELLIGENCE")
        theme.set_style(title, f"font-size: 10px; font-weight: bold; letter-spacing: 3px; "
                           f"color: {Colors.TEXT_MID}; background: transparent;")
        header_layout.addWidget(title)
        header_layout.addStretch()
        self.count_label = QLabel("0")
        theme.set_style(self.count_label, f"font-size: 11px; color: {Colors.CYAN}; background: transparent;")
        header_layout.addWidget(self.count_label)
        theme.set_style(header, f"border-bottom: 1px solid {Colors.BORDER};")
        layout.addWidget(header)

        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels(
            ["Host", "IP", "Bytes", "Packets", "Location", "Org", "Lookup"])
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 200)
        self.table.setColumnWidth(1, 120)
        self.table.setColumnWidth(2, 70)
        self.table.setColumnWidth(3, 60)
        self.table.setColumnWidth(4, 120)
        self.table.setColumnWidth(5, 100)
        self.table.verticalHeader().setDefaultSectionSize(26)
        layout.addWidget(self.table)

    def update_data(self, dest_stats: dict, ip_intel=None):
        """Refresh the destination heatmap."""
        self.table.setSortingEnabled(False)
        self.table.setRowCount(0)

        sorted_dests = sorted(dest_stats.items(), key=lambda x: x[1]["bytes"], reverse=True)[:100]
        self.count_label.setText(f"{len(sorted_dests)} destinations")

        for host, data in sorted_dests:
            row = self.table.rowCount()
            self.table.insertRow(row)

            geo = data.get("geo")
            loc = f"{geo.city}, {geo.country_code}" if geo and geo.located else ""
            org = geo.org if geo and geo.org != "Unknown" else ""

            # Only filled in for addresses the user looked up by hand
            rep = ip_intel.get_cached(data.get("ip", "")) if ip_intel else None
            risk = rep.label if rep else "—"
            risk_color = Colors.ORANGE if risk == "PROXY/VPN" else Colors.DIM_SOLID

            items = [
                host, data.get("ip", ""), f"{data['bytes']/1024:.1f}K" if data["bytes"] else "—",
                str(data["packets"]), loc, org, risk
            ]

            for col, text in enumerate(items):
                item = QTableWidgetItem(text)
                if col == 6:  # Risk column
                    theme.paint_item(item, risk_color)
                elif col == 0:
                    theme.paint_item(item, "#ffffff")
                self.table.setItem(row, col, item)

        self.table.setSortingEnabled(True)


# ---------------------------------------------------------------------------
# Session Snapshot Panel
# ---------------------------------------------------------------------------

class SessionSnapshotPanel(QFrame):
    """Periodic session snapshots for trend analysis."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setProperty("class", "CyberPanel")
        self._snapshots = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        header = QFrame()
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(12, 8, 12, 8)
        title = QLabel("SESSION SNAPSHOTS")
        theme.set_style(title, f"font-size: 10px; font-weight: bold; letter-spacing: 3px; "
                           f"color: {Colors.TEXT_MID}; background: transparent;")
        header_layout.addWidget(title)
        header_layout.addStretch()

        snap_btn = QPushButton("📸 SNAPSHOT")
        snap_btn.setFixedWidth(100)
        snap_btn.setFixedHeight(24)
        theme.set_style(snap_btn, 
            f"font-size: 9px; letter-spacing: 1px; padding: 2px 8px; "
            f"background: rgba(0,240,255,0.08); border: 1px solid rgba(0,240,255,0.2); color: {Colors.CYAN};")
        snap_btn.clicked.connect(self._take_snapshot_manual)
        header_layout.addWidget(snap_btn)

        theme.set_style(header, f"border-bottom: 1px solid {Colors.BORDER};")
        layout.addWidget(header)

        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels(
            ["Time", "Packets", "Endpoints", "Trackers", "Data", "Score", "Δ Packets"])
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.setShowGrid(False)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setDefaultSectionSize(26)
        layout.addWidget(self.table)

        self._engine = None
        self._take_snapshot_cb = None

    def set_engine(self, engine):
        self._engine = engine

    def _take_snapshot_manual(self):
        if self._engine:
            self.take_snapshot(self._engine)

    def take_snapshot(self, engine):
        """Take a snapshot of current session stats."""
        stats = engine.stats
        snap = {
            "time": time.time(),
            "packets": stats.total_packets,
            "endpoints": len(stats.unique_endpoints),
            "trackers": len(stats.trackers_found),
            "bytes": stats.total_bytes,
            "score": stats.privacy_score,
        }

        delta = 0
        if self._snapshots:
            delta = snap["packets"] - self._snapshots[-1]["packets"]

        self._snapshots.append(snap)

        row = self.table.rowCount()
        self.table.insertRow(row)

        ts = datetime.fromtimestamp(snap["time"]).strftime("%H:%M:%S")
        items = [
            ts,
            f"{snap['packets']:,}",
            str(snap["endpoints"]),
            str(snap["trackers"]),
            f"{snap['bytes']/(1024*1024):.2f} MB",
            f"{snap['score']:.0f}",
            f"+{delta:,}" if delta > 0 else str(delta),
        ]

        for col, text in enumerate(items):
            item = QTableWidgetItem(text)
            if col == 3 and snap["trackers"] > 0:
                theme.paint_item(item, Colors.RED)
            elif col == 5:
                if snap["score"] > 70:
                    theme.paint_item(item, Colors.RED)
                elif snap["score"] > 40:
                    theme.paint_item(item, Colors.ORANGE)
                else:
                    theme.paint_item(item, Colors.GREEN)
            elif col == 6 and delta > 100:
                theme.paint_item(item, Colors.YELLOW)
            self.table.setItem(row, col, item)

        self.table.scrollToBottom()
