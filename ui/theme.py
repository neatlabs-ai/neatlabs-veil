"""
Dark and light looks for VEIL.

Styles are written once, in the dark palette. In light mode every color passes
through this file on its way to the screen: dark surfaces become white, neon
becomes a deeper shade of the same hue, and text is kept readable on white.
"""

import re

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import QApplication, QTableWidget

DARK, LIGHT = "dark", "light"
_mode = DARK

INK, PAGE, PANEL = (22, 38, 58), (236, 242, 248), (255, 255, 255)
ACCENTS = {                       # neon -> a deeper shade that reads on white
    (0, 240, 255): (0, 103, 148), (255, 0, 170): (176, 18, 122), (0, 255, 102): (12, 122, 62),
    (255, 51, 68): (196, 30, 48), (255, 136, 0): (178, 84, 0), (255, 238, 0): (135, 98, 0),
    (170, 68, 255): (116, 52, 196), (255, 204, 102): (122, 78, 0), (255, 187, 51): (217, 140, 0),
    (76, 138, 150): (88, 108, 128), (127, 198, 210): (52, 76, 100), (0, 170, 221): (0, 103, 148),
    (136, 154, 170): (88, 108, 128), (192, 208, 224): INK, (102, 119, 136): (88, 108, 128),
    (68, 68, 85): (88, 108, 128),
}


def mode() -> str:
    return _mode


def is_light() -> bool:
    return _mode == LIGHT


def _luminance(rgb):
    parts = [(v / 255) / 12.92 if v / 255 <= 0.03928 else ((v / 255 + 0.055) / 1.055) ** 2.4 for v in rgb]
    return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]


def contrast(a, b) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _readable(rgb, need=4.6):
    """Darken a color, keeping its hue, until it reads on white."""
    while contrast(rgb, PANEL) < need:
        rgb = tuple(int(v * 0.93) for v in rgb)
    return rgb


def _blend(rgb, alpha, under=PANEL):
    return tuple(round(c * alpha + u * (1 - alpha)) for c, u in zip(rgb, under))


def light_rgb(rgb, text=False):
    """The light-mode version of an opaque dark-mode color."""
    if max(rgb) < 48:
        return PAGE if rgb in ((5, 5, 16), (10, 10, 26)) else PANEL
    if min(rgb) > 235:
        return INK
    return ACCENTS.get(rgb) or (_readable(rgb) if text or max(rgb) - min(rgb) > 60 else rgb)


# ---- style sheets and HTML ----

_COLOR = re.compile(r"([\w-]+\s*:\s*[^:;{}]*?)?((?<!&)#[0-9a-fA-F]{6}\b|(?<!&)#[0-9a-fA-F]{3}\b|"
                    r"rgba?\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*(?:,\s*[\d.]+\s*)?\))")


def _parse(token):
    if token[0] == "#":
        h = token[1:]
        h = "".join(c * 2 for c in h) if len(h) == 3 else h
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4)), 1.0
    n = [float(x) for x in re.findall(r"[\d.]+", token)]
    return tuple(int(v) for v in n[:3]), n[3] if len(n) > 3 else 1.0


def css(text: str) -> str:
    """Style sheet (or HTML with inline styles) for the current look."""
    if _mode == DARK:
        return text

    def swap(m):
        lead, token = m.group(1) or "", m.group(2)
        prop = lead.split(":")[0].strip().lower()
        rgb, alpha = _parse(token)
        is_text = prop in ("color", "selection-color")
        new = light_rgb(rgb, text=is_text)
        if max(rgb) < 48:                                    # a dark surface
            return lead + "#%02x%02x%02x" % new
        if is_text:
            if alpha < 1:                                    # dim text: a solid grey-blue that still reads
                new = _readable(_blend(new if rgb != (0, 240, 255) else (40, 66, 92), max(0.35, alpha)), 4.6)
            return lead + "#%02x%02x%02x" % new
        if "border" in prop or prop in ("gridline-color",):
            if rgb == (0, 240, 255) and alpha < 1:           # quiet lines
                return lead + f"rgba(40, 84, 120, {min(1, alpha * 1.5):.3f})"
        if alpha < 1:
            return lead + f"rgba({new[0]}, {new[1]}, {new[2]}, {alpha})"
        return lead + "#%02x%02x%02x" % new

    text = _COLOR.sub(swap, text)
    text = re.sub(r"letter-spacing:\s*([\d.]+)px", lambda m: f"letter-spacing: {min(0.5, float(m.group(1)))}px", text)
    return text.replace('"Consolas", "Courier New", monospace', '"Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif') \
        .replace("Consolas, monospace", "'Segoe UI', Inter, Arial, sans-serif") \
        .replace("'Segoe UI','Consolas',monospace", "'Segoe UI',Inter,Arial,sans-serif")


# Extra polish that only makes sense on white
LIGHT_EXTRA = """
.CyberPanel { border-radius: 8px; }
QPushButton { border-radius: 6px; }
QPushButton:disabled { background-color: #eef2f6; border: 1px solid #dbe3ea; color: #5b6d7f; }
QPushButton#startBtn { background-color: #0c7a3e; border: 1px solid #0c7a3e; color: #ffffff; }
QPushButton#startBtn:hover { background-color: #0a6a35; }
QPushButton#stopBtn { background-color: #ffffff; border: 1px solid #c41e30; color: #c41e30; }
QPushButton#stopBtn:hover { background-color: #fdeef0; }
QPushButton#startBtn:disabled, QPushButton#stopBtn:disabled { background-color: #eef2f6; border: 1px solid #dbe3ea; color: #5b6d7f; }
QLineEdit { border-radius: 6px; }
QHeaderView::section { background-color: #f3f7fa; color: #43586d; }
QTableWidget, QTableView { background-color: #ffffff; alternate-background-color: #f8fafc; }
QTabBar::tab { background-color: #e3ebf2; color: #43586d; border: 1px solid #d3dee8; }
QTabBar::tab:selected { background-color: #ffffff; color: #006794; border-bottom: 2px solid #006794; }
QTabWidget::pane { background-color: #ffffff; }
QScrollBar:vertical, QScrollBar:horizontal { background: #eef2f6; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal { background: #b9c7d4; }
QMessageBox, QInputDialog { background-color: #ffffff; }
"""


def app_stylesheet(size: int = 12) -> str:
    from ui.styles import CYBERPUNK_STYLESHEET
    sheet = CYBERPUNK_STYLESHEET
    for base, new in ((12, size), (11, max(9, size - 1)), (10, max(8, size - 2))):
        sheet = sheet.replace(f"font-size: {base}px", f"font-size: @{new}px")
    sheet = css(sheet.replace("@", ""))
    return sheet + LIGHT_EXTRA if is_light() else sheet


def set_style(widget, text: str):
    """Like widget.setStyleSheet, but follows later changes of look."""
    if text.startswith("border-bottom") or text.startswith("border-top"):
        text = f".{type(widget).__name__} {{ {text} }}"     # the line belongs to the bar, not to every label in it
    widget.setProperty("veil_css", text)
    widget.setStyleSheet(css(text))


# ---- drawing ----

def color(*args) -> QColor:
    """A QColor for the current look. Takes what QColor takes."""
    c = QColor(*args)
    if _mode == DARK:
        return c
    rgb, alpha = (c.red(), c.green(), c.blue()), c.alpha()
    if alpha == 0:
        return c
    new = QColor(*light_rgb(rgb, text=True))
    if min(rgb) > 235 and alpha < 255:                       # faint white marks and captions need more weight
        alpha = min(255, int(alpha * (2.6 if alpha >= 40 else 1.6)))
    new.setAlpha(alpha)
    return new


def canvas() -> QColor:
    """Background of the gauges."""
    return QColor(*PANEL) if is_light() else QColor(5, 5, 16)


def font(name, size, *rest) -> QFont:
    return QFont("Segoe UI" if is_light() else name, size + (1 if is_light() and size < 9 else 0), *rest)


def spacing(px: float) -> float:
    return 0.3 if is_light() else px


def paint_item(item, value):
    """Color a table cell so that it can be recolored later."""
    item.setData(Qt.ItemDataRole.UserRole, value)
    item.setForeground(color(value))


def apply(name: str, size: int = 12):
    """Switch the look of everything that is open."""
    global _mode
    _mode = LIGHT if name == LIGHT else DARK
    app = QApplication.instance()
    if app is None:
        return
    app.setStyleSheet(app_stylesheet(size))
    for w in app.allWidgets():
        kept = w.property("veil_css")
        if kept:
            w.setStyleSheet(css(kept))
        if isinstance(w, QTableWidget):
            for r in range(w.rowCount()):
                for c in range(w.columnCount()):
                    item = w.item(r, c)
                    value = item.data(Qt.ItemDataRole.UserRole) if item else None
                    if value:
                        item.setForeground(color(value))
        w.update()
