"""Terminal ASCII logo, ANSI color helpers, and CLI progress bar renderer."""
import os
import sys

from . import __app_name__, __version__
from .util import fmt_duration

_LOGO_LINES = [
    r"   ____                      _     ____             _   _            _ ",
    r"  | __ ) _ __ ___  __ _  ___| |__ / ___|  ___ _ __ | |_(_)_ __   ___| |",
    r"  |  _ \| '__/ _ \/ _` |/ __| '_ \\___ \ / _ \ '_ \| __| | '_ \ / _ \ |",
    r"  | |_) | | |  __/ (_| | (__| | | |___) |  __/ | | | |_| | | | |  __/ |",
    r"  |____/|_|  \___|\__,_|\___|_| |_|____/ \___|_| |_|\__|_|_| |_|\___|_|",
]

_SHIELD = [
    r"    /\_/\   ",
    r"   | [*] |  ",
    r"   | /|\ |  ",
    r"    \ | /   ",
    r"     \_/    ",
]


def supports_color(stream=None):
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return stream.isatty()
    except Exception:
        return False


def _c(text, code, colored):
    return f"\033[{code}m{text}\033[0m" if colored else text


def render_banner(colored=None):
    if colored is None:
        colored = supports_color()
    lines = []
    border = "=" * 86
    lines.append(_c(border, "36", colored))
    for shield, logo in zip(_SHIELD, _LOGO_LINES):
        lines.append(_c(shield, "1;35", colored) + _c(logo, "1;36", colored))
    subtitle = f"  [{__app_name__} v{__version__}]  Metadata-Only Telegram Threat Intel & Takedown Suite"
    lines.append(_c(subtitle, "1;32", colored))
    lines.append(_c(border, "36", colored))
    return "\n".join(lines)


def print_banner(enabled=True):
    if not enabled:
        return
    print(render_banner())


class CliProgressDisplay:
    """Clean terminal progress bar for CLI runs (single-line TTY bar or milestone log)."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout
        self.tty = False
        try:
            self.tty = bool(self.stream.isatty())
        except Exception:
            self.tty = False
        self.colored = supports_color(self.stream)
        self._last_phase = None

    def update(self, snap):
        bar = snap.bar(width=20)
        eta = fmt_duration(snap.eta_sec) if snap.eta_sec is not None else "--"
        item = (snap.current_item or "-")[:28]
        line = (
            f"{bar} | {snap.phase_label} ({snap.phase_done}/{snap.phase_total}) | "
            f"{item} | +{snap.counters['entities']}E +{snap.counters['evidence']}Ev "
            f"+{snap.counters['invites']}I | ETA {eta}"
        )
        if snap.wait_remaining > 0:
            line = f"{bar} | COOLDOWN {snap.wait_remaining}s | {snap.phase_label} ({item})"

        if self.tty:
            cols = 100
            try:
                cols = os.get_terminal_size(self.stream.fileno()).columns
            except Exception:
                pass
            trimmed = line[: max(40, cols - 1)]
            self.stream.write("\r\033[K" + _c(trimmed, "36", self.colored))
            self.stream.flush()
        elif snap.phase != self._last_phase or snap.stop_info is not None:
            self._last_phase = snap.phase
            self.stream.write(line + "\n")
            self.stream.flush()

    def finish(self, snap):
        if self.tty:
            self.stream.write("\r\033[K")
            self.stream.flush()
        status = snap.stop_info.status if snap.stop_info else snap.status
        color = "32" if status == "completed" else "31"
        print(_c(f"{snap.bar(24)} | {snap.stop_info.title if snap.stop_info else status}", color, self.colored))
