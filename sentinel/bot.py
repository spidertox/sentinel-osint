"""Owner-only Telegram Control Bot with live-edited processing bar, inline stop/refresh,
auto-scan scheduler, and full threat-intel / takedown commands.
"""
import asyncio
import logging
import re
import time
from pathlib import Path

from telethon import TelegramClient, errors, events

try:
    from telethon import Button
except ImportError:  # offline test mocks without Button
    Button = None

from . import config, reports
from .progress import ProgressTracker, format_bot_progress
from .scanner import Scanner
from .util import chunks, fmt_duration, human_size

log = logging.getLogger("breachsentinel")
BAD_TOKEN = tuple(getattr(errors, n) for n in ("AccessTokenInvalidError",) if hasattr(errors, n))
NOT_MODIFIED = tuple(getattr(errors, n) for n in ("MessageNotModifiedError",) if hasattr(errors, n))
FLOOD_ERR = tuple(getattr(errors, n) for n in ("FloodWaitError",) if hasattr(errors, n))

HELP = """BreachSentinel Control Bot (owner-only)

[Live Scan & Control]
/scan - 7-phase full scan (search, similar channels, posts, links, invites, enrich, recheck)
/deepscan - extended scan (+ global public post search)
/recheck - verify gone / restricted entities & dead invites
/watchscan - fast scan of priority watchlist targets only
/status - live progress bar (if running) or last run reason
/stop - safely stop active job & save checkpoint
/health - session auth, queue, rate-limit cooldowns & diagnostics
/errors - entities failing scans with exact error reasons
/cooldowns | /clearcooldowns - view or reset FloodWait cooldowns
/history - last 10 runs with exact stop reasons

[Intelligence & Triage]
/top [n] [min_score] - highest risk-score entities
/invites [n] - private invite links (title/members)
/search QUERY - search DB (names, titles, files, invites)
/detail NAME - deep intelligence card + score breakdown
/graph NAME - linked channels / forwards / invites network
/changes - recent takedown & resurrection log

[Takedown & Workflow]
/report NAME [standard|telegram|certin] - takedown evidence block
/bulkreport [n] [standard|telegram|certin] - dossier file
/note NAME text - add takedown/analyst note
/watch NAME | /unwatch NAME | /watchlist - priority targets
/ignore NAME | /unignore NAME | /ignored - suppress false positives
/export [csv|json|html|all] - export reports
/backup - create and download consistent SQLite DB backup

[Config]
/menu | /hide - show or hide tappable button keyboard
/stats | /keywords | /addkw WORD | /delkw WORD"""

MENU_ROWS = [
    [("🔍 Scan", "scan"), ("⚡ DeepScan", "deepscan"), ("👁 WatchScan", "watchscan")],
    [("📊 Status", "status"), ("🛑 Stop", "stop"), ("🔄 Recheck", "recheck")],
    [("🏆 Top", "top"), ("🔗 Invites", "invites"), ("🩺 Health", "health")],
    [("⚠️ Errors", "errors"), ("📈 Stats", "stats"), ("❓ Help", "help")],
]
MENU_MAP = {label: action for row in MENU_ROWS for label, action in row}


class ControlBot:
    def __init__(self, cfg, db, user, bot, keywords):
        self.cfg, self.db, self.user, self.bot = cfg, db, user, bot
        self.kw = list(keywords)
        self.lock = asyncio.Lock()
        self.active_progress = None
        # Security: untrusted channel titles/bios must NEVER be parsed as Markdown/HTML
        self.bot.parse_mode = None

    # ---- security & messaging ---------------------------------------------
    def is_owner(self, e):
        priv = getattr(e, "is_private", True)
        return bool(self.cfg.owner_id) and bool(priv) and e.sender_id == self.cfg.owner_id

    def _live_buttons(self):
        if Button is None or not hasattr(Button, "inline"):
            return None
        return [[Button.inline("⏹ Stop Scan", b"bs_stop"), Button.inline("🔄 Refresh", b"bs_status")]]

    def _menu_keyboard(self):
        if Button is None or not hasattr(Button, "text"):
            return None
        return [[Button.text(label, resize=True) for label, _ in row] for row in MENU_ROWS]

    async def say(self, ev, text, buttons=None):
        parts = chunks(text)
        for i, part in enumerate(parts):
            kwargs = {"link_preview": False}
            if buttons is not None and i == len(parts) - 1:
                kwargs["buttons"] = buttons
            await ev.reply(part, **kwargs)

    async def notify(self, text):
        if not self.cfg.owner_id:
            return None
        last_msg = None
        try:
            for part in chunks(text):
                last_msg = await self.bot.send_message(self.cfg.owner_id, part, link_preview=False)
        except Exception as ex:
            log.warning("Could not message owner (send /start to bot first): %s", ex)
        return last_msg

    def alerts(self):
        """New high-score entities/invites + CRITICAL escalations since last alert."""
        candidates = reports.ranked(self.db, self.kw, unnotified=True)
        hot = [
            (s, r)
            for s, r in candidates
            if not r["notified"] and s >= self.cfg.alert_min_score
        ][:15]
        escalated = [
            (s, r)
            for s, r in candidates
            if r["notified"] and s >= 75 and (r["last_notified_score"] or 0) < 75
        ][:10]
        inv = [
            (s, r)
            for s, r in reports.ranked_invites(self.db, self.kw, unnotified=True)
            if s >= max(20, self.cfg.alert_min_score // 2)
        ][:10]
        parts = []
        if hot:
            parts.append(
                "High-risk new discoveries:\n"
                + "\n".join(reports.entity_line(s, r) for s, r in hot)
            )
        if escalated:
            parts.append(
                "ESCALATED to CRITICAL:\n"
                + "\n".join(reports.entity_line(s, r) for s, r in escalated)
            )
        if hot or escalated:
            self.db.mark_entities_notified([(r["tg_id"], s) for s, r in (*hot, *escalated)])
        if inv:
            parts.append(
                "New private invite links (metadata only):\n"
                + "\n".join(reports.invite_line(s, r) for s, r in inv)
            )
            self.db.mark_notified("invites", [r["hash"] for _, r in inv])
        if parts:
            parts.append("Use /detail NAME or /report NAME for full takedown dossier.")
        return "\n\n".join(parts)

    async def _ensure_user_connected(self):
        if hasattr(self.user, "is_connected") and hasattr(self.user, "connect"):
            conn = self.user.is_connected()
            if asyncio.iscoroutine(conn):
                conn = await conn
            if not conn:
                log.info("Reconnecting search user client...")
                await self.user.connect()

    # ---- live-edited progress bar execution -------------------------------
    async def _run_with_live_bar(self, what, trigger, chat_id=None, reply_to=None):
        await self._ensure_user_connected()
        sc = Scanner(self.user, self.db, self.cfg, self.kw)
        phases = sc._phases_for(what)
        run_id = 0
        progress_msg = None
        last_rendered = ""
        edit_backoff_until = 0.0
        final_delivered = False

        async def _send_or_edit(text, running):
            nonlocal progress_msg, last_rendered, edit_backoff_until, final_delivered
            if chat_id is None:
                return
            if text == last_rendered:
                if not running:
                    final_delivered = True
                return
            now = time.monotonic()
            if running and now < edit_backoff_until:
                return
            buttons = self._live_buttons() if running else None
            try:
                if progress_msg is None:
                    kwargs = {"link_preview": False}
                    if buttons is not None:
                        kwargs["buttons"] = buttons
                    if reply_to is not None:
                        kwargs["reply_to"] = reply_to
                    progress_msg = await self.bot.send_message(chat_id, text, **kwargs)
                    last_rendered = text
                    if not running:
                        final_delivered = True
                elif hasattr(self.bot, "edit_message"):
                    kwargs = {"link_preview": False, "buttons": buttons}
                    await self.bot.edit_message(chat_id, progress_msg.id, text, **kwargs)
                    last_rendered = text
                    if not running:
                        final_delivered = True
                elif hasattr(progress_msg, "edit"):
                    await progress_msg.edit(text, link_preview=False)
                    last_rendered = text
                    if not running:
                        final_delivered = True
            except NOT_MODIFIED:
                last_rendered = text
                if not running:
                    final_delivered = True
            except FLOOD_ERR as ex:
                wait_s = int(getattr(ex, "seconds", 5) or 5)
                edit_backoff_until = time.monotonic() + wait_s + 1
                if not running:
                    try:
                        await self.bot.send_message(chat_id, text, link_preview=False)
                        final_delivered = True
                    except Exception:
                        pass
            except Exception as ex:
                log.debug("Progress bar update skipped: %s", ex)
                if not running:
                    try:
                        await self.bot.send_message(chat_id, text, link_preview=False)
                        final_delivered = True
                    except Exception:
                        pass

        async def on_progress(snap, force=False):
            text = format_bot_progress(snap)
            await _send_or_edit(text, running=(snap.stop_info is None))

        tracker = ProgressTracker(
            run_id,
            what,
            phases,
            on_update=on_progress,
            min_interval=self.cfg.bot_progress_interval,
        )
        self.active_progress = tracker
        try:
            await _send_or_edit(format_bot_progress(tracker.snapshot()), running=True)
            res = await sc.run_job(what, trigger=trigger, progress=tracker)
        finally:
            self.active_progress = None

        follow_parts = []
        if res.changes:
            follow_parts.append(
                "Status changes:\n" + "\n".join(f"- {n}: {o} -> {s}" for n, o, s in res.changes)
            )
        if res.warnings:
            follow_parts.append(
                "Notices:\n" + "\n".join(f"- {w}" for w in res.warnings[:8])
            )
        alerts = self.alerts()
        if alerts:
            follow_parts.append(alerts)
        return res, "\n\n".join(follow_parts), final_delivered

    async def start_job(self, ev, what):
        if self.lock.locked():
            return await ev.reply(
                "A job is already running. Use /status to watch progress or /stop to pause it."
            )
        async with self.lock:
            try:
                res, follow, final_delivered = await self._run_with_live_bar(
                    what,
                    trigger="bot",
                    chat_id=getattr(ev, "chat_id", None) or self.cfg.owner_id,
                    reply_to=getattr(ev, "id", None),
                )
            except Exception as ex:
                log.exception("%s runner crashed", what)
                return await self.say(ev, f"Runner crashed unexpectedly: {type(ex).__name__}: {ex}")
            if not final_delivered:
                await self.say(ev, res.summary)
            if follow:
                await self.say(ev, follow)

    async def auto_loop(self):
        hours = self.cfg.auto_scan_hours
        if hours <= 0:
            return
        await asyncio.sleep(30)
        while True:
            if not self.lock.locked():
                async with self.lock:
                    try:
                        res, follow, final_delivered = await self._run_with_live_bar(
                            "scan", trigger="auto_scan", chat_id=self.cfg.owner_id or None
                        )
                        if not final_delivered and res.stop_info.status != "completed":
                            await self.notify("[auto scan]\n" + res.summary)
                        if follow:
                            await self.notify("[auto scan]\n" + follow)
                    except Exception as ex:
                        log.exception("auto scan failed")
                        await self.notify(f"[auto scan failed] {type(ex).__name__}: {ex}")
            await asyncio.sleep(hours * 3600)

    # ---- live control handlers --------------------------------------------
    async def h_myid(self, ev):
        await ev.reply(str(ev.sender_id))

    async def h_help(self, ev):
        await self.say(ev, HELP, buttons=self._menu_keyboard())

    async def h_menu(self, ev):
        await ev.reply("BreachSentinel Keyboard Menu ready.", buttons=self._menu_keyboard())

    async def h_hide(self, ev):
        if Button is not None and hasattr(Button, "clear"):
            await ev.reply("Keyboard hidden. Send /menu anytime to restore it.", buttons=Button.clear())
        else:
            await ev.reply("Send /menu anytime to show the keyboard.")

    async def h_menu_button(self, ev):
        txt = (getattr(ev, "raw_text", None) or "").strip()
        action = MENU_MAP.get(txt)
        if not action:
            return
        fn = getattr(self, f"h_{action}", None)
        if fn:
            await fn(ev)

    async def h_scan(self, ev):
        await self.start_job(ev, "scan")

    async def h_deepscan(self, ev):
        await self.start_job(ev, "deepscan")

    async def h_recheck(self, ev):
        await self.start_job(ev, "recheck")

    async def h_watchscan(self, ev):
        await self.start_job(ev, "watchscan")

    async def h_status(self, ev):
        if self.active_progress is not None:
            await self.say(ev, format_bot_progress(self.active_progress.snapshot()))
            return
        runs = self.db.recent_runs(1)
        if not runs:
            await self.say(ev, "Idle. No scan has been run yet. Send /scan to start.")
            return
        r = runs[0]
        lines = [
            f"System Idle | Last Run #{r['id']} ({r['job_type']} via {r['trigger']})",
            f"Status: {r['status']} ({r['progress_pct']}%) | Code: {r['stop_code'] or '-'}",
            f"Started: {r['started_at']} | Ended: {r['ended_at'] or '-'}",
        ]
        if r["stop_reason"]:
            lines.append(f"Reason: {r['stop_reason']}")
        if r["stop_remedy"]:
            lines.append(f"Next Step: {r['stop_remedy']}")
        cds = self.db.active_cooldowns()
        if cds:
            lines.append("Active Rate-Limit Cooldowns:")
            for cd in cds:
                lines.append(f" - {cd['bucket']}: {fmt_duration(cd['seconds'])} left")
        await self.say(ev, "\n".join(lines))

    async def h_stop(self, ev):
        if self.active_progress is None:
            await ev.reply("No active scan is currently running.")
            return
        self.active_progress.request_stop("Stopped by owner via /stop command")
        await ev.reply("Stop requested. Saving checkpoint and finishing safely...")

    async def h_health(self, ev):
        auth_txt = "unknown"
        try:
            if hasattr(self.user, "is_user_authorized"):
                auth_txt = "authorized" if await self.user.is_user_authorized() else "NOT authorized (re-login needed)"
        except Exception as ex:
            auth_txt = f"error ({type(ex).__name__}: {ex})"

        db_size = Path(self.db.path).stat().st_size if Path(self.db.path).exists() else 0
        due_scan = len(self.db.to_scan(self.cfg.rescan_hours, 9999))
        due_links = self.db.one("SELECT COUNT(*) FROM links WHERE resolved=0") or 0
        due_inv = self.db.one("SELECT COUNT(*) FROM invites WHERE state='pending'") or 0
        err_ents = self.db.one("SELECT COUNT(*) FROM entities WHERE fail_count > 0") or 0
        runs = self.db.recent_runs(1)
        last_line = "none"
        if runs:
            r = runs[0]
            last_line = f"#{r['id']} {r['status']} ({r['stop_code'] or 'OK'}) - {r['stop_reason'] or ''}"
        cds = self.db.active_cooldowns()
        cd_txt = ", ".join(f"{c['bucket']} ({fmt_duration(c['seconds'])})" for c in cds) or "none"
        lines = [
            "BreachSentinel Health Diagnostics:",
            f"- User Session: {auth_txt}",
            f"- Running Job: {self.active_progress.job_type if self.active_progress else 'idle'}",
            f"- Auto Scan: {'every ' + f'{self.cfg.auto_scan_hours:g}h' if self.cfg.auto_scan_hours > 0 else 'off'}",
            f"- DB Size: {human_size(db_size)}",
            f"- Queue: {due_scan} channels due | {due_links} links | {due_inv} pending invites",
            f"- Active Cooldowns: {cd_txt}",
            f"- Targets with skip errors: {err_ents}",
            f"- Last Run: {last_line}",
        ]
        await self.say(ev, "\n".join(lines))

    async def h_cooldowns(self, ev):
        cds = self.db.active_cooldowns()
        if not cds:
            return await self.say(ev, "No active Telegram rate-limit cooldowns.")
        lines = ["Active Rate-Limit Cooldowns:"]
        for c in cds:
            lines.append(f"- {c['bucket']}: {fmt_duration(c['seconds'])} left ({c['reason'] or '-'})")
        await self.say(ev, "\n".join(lines))

    async def h_clearcooldowns(self, ev):
        n = self.db.clear_cooldowns()
        await ev.reply(f"Cleared {n} saved rate-limit cooldown(s).")

    async def h_history(self, ev):
        await self.say(ev, reports.history_text(self.db, 10))

    async def h_errors(self, ev):
        await self.say(ev, reports.errors_text(self.db, 25))

    async def h_backup(self, ev):
        out_dir = Path(self.cfg.export_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
        dest = out_dir / f"sentinel_backup_{stamp}.db"
        self.db.backup_to(dest)
        await self.bot.send_file(ev.chat_id, str(dest))

    async def h_callback(self, ev):
        if not self.is_owner(ev):
            if hasattr(ev, "answer"):
                await ev.answer("Unauthorized", alert=True)
            return
        data = getattr(ev, "data", b"")
        if data == b"bs_stop":
            if self.active_progress is None:
                if hasattr(ev, "answer"):
                    await ev.answer("No job running", alert=False)
                return
            self.active_progress.request_stop("Stopped by owner via Stop button")
            if hasattr(ev, "answer"):
                await ev.answer("Stopping safely...", alert=False)
        elif data == b"bs_status":
            if self.active_progress is not None and hasattr(ev, "edit"):
                try:
                    await ev.edit(
                        format_bot_progress(self.active_progress.snapshot()),
                        link_preview=False,
                        buttons=self._live_buttons(),
                    )
                except Exception:
                    pass
            if hasattr(ev, "answer"):
                await ev.answer("Refreshed", alert=False)

    # ---- intel & reporting handlers ---------------------------------------
    async def h_stats(self, ev):
        await self.say(ev, reports.stats_text(self.db, self.kw))

    async def h_top(self, ev):
        groups = ev.pattern_match.groups() if getattr(ev, "pattern_match", None) else ()
        n_raw = groups[0] if len(groups) > 0 else None
        min_raw = groups[1] if len(groups) > 1 else None
        n = int(n_raw) if n_raw else 12
        min_s = int(min_raw) if min_raw else 0
        await self.say(ev, reports.top_text(self.db, self.kw, n=n, min_score=min_s))

    async def h_invites(self, ev):
        groups = ev.pattern_match.groups() if getattr(ev, "pattern_match", None) else ()
        arg = groups[0] if len(groups) > 0 else None
        await self.say(ev, reports.invites_text(self.db, self.kw, int(arg) if arg else 12))

    async def h_search(self, ev):
        q = (ev.pattern_match.group(1) or "").strip()
        await self.say(ev, reports.search_text(self.db, self.kw, q))

    async def h_detail(self, ev):
        key = (ev.pattern_match.group(1) or "").strip()
        if not key:
            return await ev.reply("usage: /detail NAME")
        await self.say(ev, reports.detail_text(self.db, key, self.kw) or "not in DB")

    async def h_graph(self, ev):
        key = (ev.pattern_match.group(1) or "").strip()
        if not key:
            return await ev.reply("usage: /graph NAME")
        await self.say(ev, reports.graph_text(self.db, key) or "not in DB")

    async def h_changes(self, ev):
        await self.say(ev, reports.changes_text(self.db, 20))

    async def h_report(self, ev):
        key = (ev.pattern_match.group(1) or "").strip()
        tpl = (ev.pattern_match.group(2) or "standard").strip()
        if not key:
            return await ev.reply("usage: /report NAME [standard|telegram|certin]")
        await self.say(ev, reports.report(self.db, key, self.kw, template=tpl) or "not in DB")

    async def h_bulkreport(self, ev):
        n_raw = ev.pattern_match.group(1)
        tpl = (ev.pattern_match.group(2) or "standard").strip()
        n = int(n_raw) if n_raw else 10
        p = reports.write_bulk_dossier(self.db, self.kw, self.cfg.export_dir, top_n=n, template=tpl)
        await self.bot.send_file(ev.chat_id, str(p))

    async def h_note(self, ev):
        key, text = (ev.pattern_match.group(1) or "").strip(), (ev.pattern_match.group(2) or "").strip()
        if not (key and text):
            return await ev.reply("usage: /note NAME text")
        await ev.reply("noted" if reports.add_note(self.db, key, text) else "not in DB")

    async def h_watch(self, ev):
        key = (ev.pattern_match.group(1) or "").strip()
        if not key:
            return await ev.reply("usage: /watch NAME")
        await ev.reply("added to watchlist" if self.db.set_flag(key, "watched", True) else "not in DB")

    async def h_unwatch(self, ev):
        key = (ev.pattern_match.group(1) or "").strip()
        if not key:
            return await ev.reply("usage: /unwatch NAME")
        await ev.reply("removed from watchlist" if self.db.set_flag(key, "watched", False) else "not in DB")

    async def h_watchlist(self, ev):
        await self.say(ev, reports.watchlist_text(self.db, self.kw))

    async def h_ignore(self, ev):
        key = (ev.pattern_match.group(1) or "").strip()
        if not key:
            return await ev.reply("usage: /ignore NAME")
        await ev.reply("ignored (false positive suppressed)" if self.db.set_flag(key, "ignored", True) else "not in DB")

    async def h_unignore(self, ev):
        key = (ev.pattern_match.group(1) or "").strip()
        if not key:
            return await ev.reply("usage: /unignore NAME")
        await ev.reply("unignored" if self.db.set_flag(key, "ignored", False) else "not in DB")

    async def h_ignored(self, ev):
        await self.say(ev, reports.ignored_text(self.db))

    async def h_export(self, ev):
        fmt = (ev.pattern_match.group(1) or "all").strip()
        for p in reports.export_all(self.db, self.kw, self.cfg.export_dir, fmt=fmt):
            await self.bot.send_file(ev.chat_id, str(p))

    async def h_keywords(self, ev):
        await self.say(ev, "Keywords: " + ", ".join(self.kw))

    async def h_addkw(self, ev):
        word = (ev.pattern_match.group(1) or "").strip().lower()
        if not word:
            return await ev.reply("usage: /addkw WORD")
        if word not in self.kw:
            self.kw.append(word)
            config.save_keywords(self.kw)
        await self.say(ev, "Keywords: " + ", ".join(self.kw))

    async def h_delkw(self, ev):
        word = (ev.pattern_match.group(1) or "").strip().lower()
        if word in self.kw and len(self.kw) > 1:
            self.kw.remove(word)
            config.save_keywords(self.kw)
        await self.say(ev, "Keywords: " + ", ".join(self.kw))

    def register(self):
        def on(pattern, fn):
            self.bot.add_event_handler(fn, events.NewMessage(pattern=pattern, func=self.is_owner))

        on(r"^/(?:start|help)\b", self.h_help)
        on(r"^/menu\b", self.h_menu)
        on(r"^/hide\b", self.h_hide)
        on(r"^/scan\b", self.h_scan)
        on(r"^/deepscan\b", self.h_deepscan)
        on(r"^/recheck\b", self.h_recheck)
        on(r"^/watchscan\b", self.h_watchscan)
        on(r"^/status\b", self.h_status)
        on(r"^/stop\b", self.h_stop)
        on(r"^/health\b", self.h_health)
        on(r"^/cooldowns\b", self.h_cooldowns)
        on(r"^/clearcooldowns\b", self.h_clearcooldowns)
        on(r"^/history\b", self.h_history)
        on(r"^/errors\b", self.h_errors)
        on(r"^/backup\b", self.h_backup)
        on(r"^/stats\b", self.h_stats)
        on(r"^/top\b(?:\s+(\d+))?(?:\s+(\d+))?", self.h_top)
        on(r"^/invites\b\s*(\d*)", self.h_invites)
        on(r"^/search\b\s*(.*)", self.h_search)
        on(r"^/detail\b\s*(\S*)", self.h_detail)
        on(r"^/graph\b\s*(\S*)", self.h_graph)
        on(r"^/changes\b", self.h_changes)
        on(r"^/report\b\s*(\S*)(?:\s+(\S+))?", self.h_report)
        on(r"^/bulkreport\b(?:\s+(\d+))?(?:\s+(\S+))?", self.h_bulkreport)
        on(r"^/note\b\s*(\S*)\s*(.*)", self.h_note)
        on(r"^/watch\b\s*(\S*)", self.h_watch)
        on(r"^/unwatch\b\s*(\S*)", self.h_unwatch)
        on(r"^/watchlist\b", self.h_watchlist)
        on(r"^/ignore\b\s*(\S*)", self.h_ignore)
        on(r"^/unignore\b\s*(\S*)", self.h_unignore)
        on(r"^/ignored\b", self.h_ignored)
        on(r"^/export\b\s*(\S*)", self.h_export)
        on(r"^/keywords\b", self.h_keywords)
        on(r"^/addkw\b\s*(.*)", self.h_addkw)
        on(r"^/delkw\b\s*(.*)", self.h_delkw)
        menu_pat = "^(?:" + "|".join(re.escape(lbl) for lbl in MENU_MAP) + ")$"
        on(menu_pat, self.h_menu_button)
        # /myid is intentionally open in DM so the owner can obtain their numeric Telegram ID
        self.bot.add_event_handler(
            self.h_myid, events.NewMessage(pattern=r"^/myid\b", func=lambda e: bool(e.is_private))
        )
        if hasattr(events, "CallbackQuery"):
            self.bot.add_event_handler(self.h_callback, events.CallbackQuery())


async def run_bot(cfg, db, keywords):
    if not cfg.bot_token:
        raise SystemExit("BOT_TOKEN missing in .env (create a bot with @BotFather).")
    user = TelegramClient(cfg.user_session, cfg.api_id, cfg.api_hash, flood_sleep_threshold=0)
    await user.connect()
    if not await user.is_user_authorized():
        await user.disconnect()
        raise SystemExit("The search account is not logged in. Run first:  python3 main.py login")
    bot = TelegramClient(cfg.bot_session, cfg.api_id, cfg.api_hash)
    try:
        await bot.start(bot_token=cfg.bot_token)
    except BAD_TOKEN:
        await user.disconnect()
        raise SystemExit("BOT_TOKEN was rejected by Telegram - copy it again from @BotFather.")
    app = ControlBot(cfg, db, user, bot, keywords)
    app.register()
    if not cfg.owner_id:
        log.warning("OWNER_ID not set: send /myid to your bot, paste it in .env, then restart.")
    log.info(
        "BreachSentinel bot online | auto scan: %s",
        f"every {cfg.auto_scan_hours:g}h" if cfg.auto_scan_hours > 0 else "off",
    )
    task = asyncio.create_task(app.auto_loop())
    try:
        await bot.run_until_disconnected()
    finally:
        if app.active_progress is not None:
            app.active_progress.request_stop("Bot shutting down")
        task.cancel()
        await user.disconnect()
