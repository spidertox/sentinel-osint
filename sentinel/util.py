"""Shared utilities: logging, polite jittered delays, session lock, chunking, formatting."""
import asyncio
import logging
import logging.handlers
import os
import random
from pathlib import Path


def setup_logging(data_dir):
    """Configure rotating file + console logging."""
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers.clear()
    handlers = (
        logging.StreamHandler(),
        logging.handlers.RotatingFileHandler(
            Path(data_dir) / "sentinel.log",
            maxBytes=2_000_000,
            backupCount=3,
            encoding="utf-8",
        ),
    )
    for h in handlers:
        h.setFormatter(fmt)
        root.addHandler(h)
    logging.getLogger("telethon").setLevel(logging.WARNING)


def nap(a=2.0, b=4.0):
    """Random polite pause between Telegram API calls."""
    return asyncio.sleep(random.uniform(a, b))


def chunks(text, size=4000):
    """Split text cleanly along newlines for Telegram's 4096-character limit."""
    text = text or "done"
    if len(text) <= size:
        return [text]
    out, cur = [], []
    cur_len = 0
    for line in text.splitlines(keepends=True):
        if len(line) > size:
            if cur:
                out.append("".join(cur).rstrip("\n"))
                cur, cur_len = [], 0
            for i in range(0, len(line), size):
                out.append(line[i : i + size])
            continue
        if cur_len + len(line) > size and cur:
            out.append("".join(cur).rstrip("\n"))
            cur, cur_len = [], 0
        cur.append(line)
        cur_len += len(line)
    if cur:
        out.append("".join(cur).rstrip("\n"))
    return out or ["done"]


def fmt_duration(seconds):
    """Format seconds as e.g. '42s', '3m 12s', '1h 05m'."""
    if seconds is None:
        return "?"
    s = max(0, int(round(seconds)))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m {sec:02d}s"
    if m:
        return f"{m}m {sec:02d}s"
    return f"{sec}s"


def human_size(n):
    if n is None:
        return "?"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def _alive(pid):
    if os.name == "nt":
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class SessionLock:
    """Prevent concurrent access to the same Telethon SQLite session file."""

    def __init__(self, path):
        self.path = Path(path)

    def __enter__(self):
        if self.path.exists():
            try:
                pid = int(self.path.read_text().strip() or 0)
            except ValueError:
                pid = 0
            if pid and pid != os.getpid() and _alive(pid):
                raise SystemExit(
                    f"Another BreachSentinel process (PID {pid}) is already using this Telegram session. "
                    f"Stop it first (or run /scan inside the control bot). "
                    f"If no process is running, delete {self.path}."
                )
        self.path.write_text(str(os.getpid()))
        return self

    def __exit__(self, *exc):
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
