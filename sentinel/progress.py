"""Live multi-phase progress tracking, ETA calculation, cooperative cancellation & Telegram/CLI bar formatting."""
import asyncio
import time
from dataclasses import dataclass, field

from .diagnostics import JobCancelledError, StopInfo
from .util import fmt_duration

PHASE_LABELS = {
    "discover": "Keyword Discovery",
    "global_search": "Global Post Search",
    "recommendations": "Similar Channels",
    "scan_posts": "Scanning Public Posts",
    "follow_links": "Resolving Handles",
    "invites": "Checking Private Invites",
    "enrich": "Enriching Profiles & Links",
    "recheck": "Takedown Verification",
}


@dataclass
class ProgressSnapshot:
    run_id: int
    job_type: str
    phase: str
    phase_label: str
    phase_index: int
    total_phases: int
    phase_done: int
    phase_total: int
    current_item: str
    overall_pct: int
    elapsed_sec: float
    eta_sec: float | None
    counters: dict = field(default_factory=dict)
    last_event: str = ""
    wait_remaining: int = 0
    status: str = "running"
    stop_info: StopInfo | None = None

    def bar(self, width=18):
        filled = max(0, min(width, round((self.overall_pct / 100.0) * width)))
        return f"[{'█' * filled}{'░' * (width - filled)}] {self.overall_pct:3d}%"


def format_bot_progress(snap):
    """Render a crisp, mobile-friendly Telegram progress card (plain text, parse_mode=None safe)."""
    c = snap.counters
    title_map = {
        "scan": "FULL SCAN",
        "deepscan": "DEEP SUPER SCAN",
        "recheck": "TAKEDOWN RECHECK",
        "watchscan": "WATCHLIST SCAN",
        "auto_scan": "AUTO SCAN",
    }
    job_title = title_map.get(snap.job_type, snap.job_type.upper())

    if snap.stop_info is None:
        header = f"⚡ BreachSentinel | {job_title} RUNNING"
        status_line = f"{snap.bar(16)}  (Phase {snap.phase_index}/{snap.total_phases})"
    else:
        st = snap.stop_info.status
        if st == "completed":
            icon = "✅"
            state_txt = "COMPLETED"
        elif st == "partial_flood":
            icon = "⚠️"
            state_txt = "COMPLETED (RATE-LIMIT PAUSE)"
        elif st == "paused_flood":
            icon = "⏸"
            state_txt = "PAUSED (RATE LIMIT)"
        elif st == "stopped_user":
            icon = "🛑"
            state_txt = "STOPPED BY OWNER"
        else:
            icon = "❌"
            state_txt = "STOPPED WITH ERROR"
        header = f"{icon} BreachSentinel | {job_title} {state_txt}"
        status_line = f"{snap.bar(16)}  ({snap.phase_index}/{snap.total_phases} phases)"

    lines = [header, status_line, ""]

    if snap.stop_info is None:
        lines.append(f"📍 Phase: {snap.phase_label} ({snap.phase_done}/{snap.phase_total})")
        if snap.current_item:
            lines.append(f"🎯 Target: {snap.current_item}")
        eta_txt = fmt_duration(snap.eta_sec) if snap.eta_sec is not None else "calculating..."
        lines.append(f"⏱ Elapsed: {fmt_duration(snap.elapsed_sec)} | ETA: {eta_txt}")
        if snap.wait_remaining > 0:
            lines.append(f"⏳ Rate-limit cooldown: {snap.wait_remaining}s remaining (auto-resuming)...")
    else:
        verb = "Finished at" if snap.stop_info.status in ("completed", "partial_flood") else "Stopped at"
        lines.append(f"⏱ Duration: {fmt_duration(snap.elapsed_sec)} | {verb}: {snap.phase_label}")
        if snap.current_item:
            lines.append(f"🎯 Last Target: {snap.current_item}")

    lines.append("")
    lines.append(
        "📊 Discovered:\n"
        f"• Entities: +{c.get('entities', 0)}  | Evidence: +{c.get('evidence', 0)}\n"
        f"• Invites:  +{c.get('invites', 0)}  | Links: +{c.get('links', 0)}\n"
        f"• Edges:    +{c.get('edges', 0)}  | Changes: {c.get('changes', 0)} | Skips: {c.get('warnings', 0)}"
    )

    if snap.last_event and snap.stop_info is None:
        lines.append(f"\n⚡ Last: {snap.last_event}")

    if snap.stop_info is not None and snap.stop_info.status == "partial_flood":
        lines.append("\n⚠️ RATE-LIMIT NOTICE (KAARAN):")
        lines.append(snap.stop_info.format_block())
    elif snap.stop_info is not None and snap.stop_info.status != "completed":
        lines.append("\n🛑 STOP REASON (KAARAN):")
        lines.append(snap.stop_info.format_block())
    elif snap.stop_info is None:
        lines.append("\n💡 Commands: /status (refresh) | /stop (save & pause)")

    return "\n".join(lines)


class ProgressTracker:
    """Thread/async-safe job progress state with throttled observers and cooperative cancellation."""

    def __init__(self, run_id, job_type, phases, on_update=None, min_interval=0.5):
        self.run_id = run_id
        self.job_type = job_type
        self.phases = list(phases) or [("job", "Running")]
        self.on_update = on_update
        self.min_interval = min_interval

        self.started_mono = time.monotonic()
        self.phase_idx = 0
        self.phase = self.phases[0][0]
        self.phase_label = self.phases[0][1]
        self.phase_done = 0
        self.phase_total = 0
        self.current_item = ""
        self.last_event = "Initializing..."
        self.wait_remaining = 0
        self.stop_info = None
        self.counters = {
            "entities": 0,
            "evidence": 0,
            "invites": 0,
            "links": 0,
            "edges": 0,
            "changes": 0,
            "warnings": 0,
            "errors": 0,
        }

        self._cancel_requested = False
        self._cancel_reason = ""
        self._stop_event = asyncio.Event()
        self._last_emit = 0.0

    def request_stop(self, reason="Stopped by owner (/stop)"):
        self._cancel_requested = True
        self._cancel_reason = reason
        self._stop_event.set()

    @property
    def is_cancelled(self):
        return self._cancel_requested

    def check_cancelled(self):
        if self._cancel_requested:
            raise JobCancelledError(self._cancel_reason or "Stopped by owner (/stop)")

    async def sleep(self, seconds):
        """Sleep up to `seconds`, waking up immediately if /stop is requested."""
        self.check_cancelled()
        if seconds <= 0:
            return
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass
        self.check_cancelled()

    def _compute_pct(self):
        if self.stop_info is not None and self.stop_info.status in ("completed", "partial_flood"):
            return 100
        total_p = max(1, len(self.phases))
        if self.phase_total <= 0:
            frac = 0.0 if self.stop_info is None else 0.0
        else:
            frac = min(1.0, self.phase_done / self.phase_total)
        pct = int(round(((self.phase_idx + frac) / total_p) * 100))
        return max(0, min(99 if self.stop_info is None else 100, pct))

    def snapshot(self):
        elapsed = max(0.0, time.monotonic() - self.started_mono)
        pct = self._compute_pct()
        eta = None
        if self.stop_info is None and pct >= 3 and elapsed >= 1.0:
            eta = elapsed * (100.0 - pct) / pct
        return ProgressSnapshot(
            run_id=self.run_id,
            job_type=self.job_type,
            phase=self.phase,
            phase_label=self.phase_label,
            phase_index=min(self.phase_idx + 1, len(self.phases)),
            total_phases=len(self.phases),
            phase_done=self.phase_done,
            phase_total=self.phase_total,
            current_item=self.current_item,
            overall_pct=pct,
            elapsed_sec=elapsed,
            eta_sec=eta,
            counters=dict(self.counters),
            last_event=self.last_event,
            wait_remaining=self.wait_remaining,
            status=self.stop_info.status if self.stop_info else "running",
            stop_info=self.stop_info,
        )

    async def emit(self, force=False):
        if not self.on_update:
            return
        now = time.monotonic()
        if not force and (now - self._last_emit) < self.min_interval:
            return
        self._last_emit = now
        snap = self.snapshot()
        res = self.on_update(snap, force=force)
        if asyncio.iscoroutine(res):
            await res

    async def start_phase(self, key, total, event=None):
        self.check_cancelled()
        for idx, (k, label) in enumerate(self.phases):
            if k == key:
                self.phase_idx = idx
                self.phase = k
                self.phase_label = label
                break
        else:
            self.phase = key
            self.phase_label = PHASE_LABELS.get(key, key)
        self.phase_done = 0
        self.phase_total = max(0, int(total))
        self.current_item = ""
        self.wait_remaining = 0
        if event:
            self.last_event = event
        await self.emit(force=True)

    async def advance(self, item="", done=None, event=None, force=False):
        self.check_cancelled()
        if item:
            self.current_item = item
        if done is None:
            self.phase_done += 1
        else:
            self.phase_done = done
        if event:
            self.last_event = event
        await self.emit(force=force)

    def bump(self, key, amount=1):
        self.counters[key] = self.counters.get(key, 0) + amount

    async def wait_with_countdown(self, seconds, item=""):
        """Cooperate during short Telegram FloodWait by ticking countdown on the live bar."""
        rem = max(1, int(seconds))
        self.current_item = item or self.current_item
        while rem > 0:
            self.check_cancelled()
            self.wait_remaining = rem
            self.last_event = f"FloodWait cooldown ({rem}s remaining)"
            await self.emit(force=True)
            step = min(rem, 3)
            await self.sleep(step)
            rem -= step
        self.wait_remaining = 0
        await self.emit(force=True)

    async def finish(self, stop_info):
        self.stop_info = stop_info
        self.wait_remaining = 0
        await self.emit(force=True)
        return self.snapshot()
