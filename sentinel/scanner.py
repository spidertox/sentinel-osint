"""Multi-phase metadata-only Telegram discovery & takedown scanner.
Never joins groups, never downloads files, never stores post text, and never stores personal user accounts.
"""
import asyncio
import logging
import random
import re
import sqlite3
from dataclasses import dataclass
from urllib.parse import urlparse

from telethon import errors, functions, types

from .diagnostics import (
    AUTH_ERRORS,
    BANNED_ERRORS,
    FLOOD_ERRORS,
    NETWORK_ERRORS,
    PRIVATE_TARGET_ERRORS,
    JobCancelledError,
    StopInfo,
    classify_error,
    completed_stop,
    partial_flood_stop,
)
from .progress import PHASE_LABELS, ProgressSnapshot, ProgressTracker
from .util import fmt_duration, nap

_ORIG_NAP = nap

log = logging.getLogger("breachsentinel")

HANDLE = re.compile(
    r"(?:t(?:elegram)?\.me/|tg://resolve\?domain=|(?<![\w.])@)([A-Za-z][A-Za-z0-9_]{4,31})\b"
)
INVITE = re.compile(
    r"(?:t(?:elegram)?\.me/(?:\+|joinchat/)|tg://join\?invite=)([A-Za-z0-9_-]{16,})"
)
URL_RX = re.compile(r"https?://[^\s<>()\"']+", re.IGNORECASE)
SKIP_HANDLES = {
    "joinchat",
    "addstickers",
    "addemoji",
    "share",
    "proxy",
    "socks",
    "telegram",
    "username",
    "admin",
    "owner",
    "support",
    "contact",
    "channel",
    "everyone",
    "here",
    "all",
    "gmail",
    "yahoo",
    "outlook",
    "hotmail",
    "proton",
    "protonmail",
    "icloud",
    "boost",
    "giftcode",
    "botfather",
    "noreply",
}
SKIP_DOMAINS = {"t.me", "telegram.me", "telegram.org", "telegra.ph", "youtu.be", "youtube.com"}
DEAD_INVITE = tuple(
    getattr(errors, n)
    for n in ("InviteHashExpiredError", "InviteHashInvalidError", "InviteHashEmptyError")
    if hasattr(errors, n)
)
NOT_FOUND_ERRORS = tuple(
    getattr(errors, n)
    for n in ("UsernameNotOccupiedError", "UsernameInvalidError", "ChannelInvalidError")
    if hasattr(errors, n)
)
CHANNEL_FORBIDDEN = getattr(types, "ChannelForbidden", None)
USER_EMPTY = getattr(types, "UserEmpty", None)

_HIGH_LINK_WORDS = (
    "leak",
    "breach",
    "dump",
    "db",
    "lookup",
    "osint",
    "combo",
    "logs",
    "aadhaar",
    "pan",
    "stealer",
    "backup",
    "mirror",
    "hack",
    "data",
)

_BTC_RX = re.compile(r"\b(?:bc1[a-z0-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_TRC20_RX = re.compile(r"\bT[A-Za-z1-9]{33}\b")
_ETH_RX = re.compile(r"\b0x[a-fA-F0-9]{40}\b")


def keyword_regex(words):
    """Whole-word match (plural 's' and trailing digits like leak2026.csv allowed; 'logs' != 'blogs')."""
    words = sorted({w for w in words if w}, key=len, reverse=True)
    if not words:
        return None
    return re.compile(r"(?<![a-z0-9])(" + "|".join(re.escape(w) for w in words) + r")(?:s?(?![a-z]))")


def describe(e):
    """Public bot/channel/group -> metadata dict for DB. Normal people and private chats -> None."""
    if isinstance(e, types.User):
        if not getattr(e, "bot", False):
            return None
        kind = "bot"
    elif isinstance(e, types.Channel):
        kind = "channel" if getattr(e, "broadcast", True) else "group"
    else:
        return None
    handle = e.username or next(
        (u.username for u in (getattr(e, "usernames", None) or []) if getattr(u, "active", False)),
        None,
    )
    if not handle:
        return None
    return {
        "tg_id": e.id,
        "kind": kind,
        "username": handle,
        "title": getattr(e, "title", None) or getattr(e, "first_name", None),
        "members": getattr(e, "participants_count", None),
    }


def restriction_text(e):
    reasons = getattr(e, "restriction_reason", None) or []
    return (
        ", ".join(f"{getattr(r, 'platform', '?')}:{getattr(r, 'reason', '?')}" for r in reasons)
        or "restricted"
    )


def message_text(m):
    """Visible message text plus hidden hyperlink URLs and inline button URLs."""
    parts = [getattr(m, "raw_text", None) or ""]
    parts += [u for u in (getattr(ent, "url", None) for ent in (getattr(m, "entities", None) or [])) if u]
    for row in getattr(getattr(m, "reply_markup", None), "rows", None) or []:
        parts += [u for u in (getattr(b, "url", None) for b in (getattr(row, "buttons", None) or [])) if u]
    return " ".join(parts).replace("t.me/s/", "t.me/")


def extract_domains(text):
    """Extract unique external hostnames (no full URLs, no Telegram links) for attribution clues."""
    out = []
    for raw in URL_RX.findall(text or ""):
        host = (urlparse(raw).hostname or "").lower().lstrip("www.")
        if host and host not in SKIP_DOMAINS and not host.endswith(".telegram.org") and host not in out:
            out.append(host)
    return out


def extract_payment_flags(text):
    """Return indicator tags ('btc', 'trc20', 'eth') without storing raw addresses."""
    flags = []
    if _BTC_RX.search(text or ""):
        flags.append("btc")
    if _TRC20_RX.search(text or ""):
        flags.append("trc20")
    if _ETH_RX.search(text or ""):
        flags.append("eth")
    return flags


@dataclass
class JobResult:
    run_id: int
    stop_info: StopInfo
    snapshot: ProgressSnapshot
    summary: str
    changes: list
    warnings: list


class Scanner:
    def __init__(self, client, db, cfg, keywords, progress=None):
        self.client, self.db, self.cfg = client, db, cfg
        self.keywords = [k for k in keywords if k]
        self.rx = keyword_regex(self.keywords)
        self.progress = progress
        self.warnings = []
        self.changes = []
        self.flood_pauses = []  # (phase, item, seconds)
        self.skipped_cooldowns = []  # (phase, bucket, rem_seconds)
        self._phases_completed = 0
        self._last_flood_exc = None
        self._last_flood_where = ("", "")

    def _warn(self, msg):
        log.warning(msg)
        self.warnings.append(msg)
        if self.progress:
            self.progress.bump("warnings")

    def _is_fatal(self, ex):
        return isinstance(ex, AUTH_ERRORS + BANNED_ERRORS + NETWORK_ERRORS + FLOOD_ERRORS)

    async def _sleep(self, a=2.0, b=4.0):
        if nap is not _ORIG_NAP:
            return await nap(a, b)
        delay = random.uniform(a, max(a, b))
        if self.progress is not None:
            await self.progress.sleep(delay)
        else:
            await asyncio.sleep(delay)

    def _link_priority(self, handle, watched_src=False):
        low = handle.lower()
        prio = 0
        if self.rx and self.rx.search(low):
            prio += 12
        if any(w in low for w in _HIGH_LINK_WORDS):
            prio += 8
        if low.endswith("bot"):
            prio += 5
        if watched_src:
            prio += 4
        return prio

    async def _cached_input_peer(self, tid, kind="channel"):
        if not (hasattr(self.client, "get_input_entity") and hasattr(types, "PeerChannel") and hasattr(types, "PeerUser")):
            return None
        try:
            peer = types.PeerUser(tid) if kind == "bot" else types.PeerChannel(tid)
            return await self.client.get_input_entity(peer)
        except Exception:
            return None

    async def _check_cooldown(self, phase, bucket):
        rem, _ = self.db.cooldown_remaining(bucket)
        if rem > 0:
            msg = f"{phase} skipped: {bucket} cooldown active ({fmt_duration(rem)} remaining)"
            self._warn(msg)
            self.skipped_cooldowns.append((phase, bucket, rem))
            if self.progress:
                await self.progress.start_phase(phase, 0, msg)
            return True
        return False

    def _handle_phase_flood(self, ex, phase, bucket, item):
        secs = max(1, int(getattr(ex, "seconds", 0) or 0))
        self.db.commit()
        self.db.set_cooldown(bucket, secs, f"FloodWait {fmt_duration(secs)} during {phase} on {item}")
        self._last_flood_exc = ex
        self._last_flood_where = (phase, item)
        self.flood_pauses.append((phase, item, secs))
        self._warn(f"{phase} paused on {item}: Telegram FloodWait {fmt_duration(secs)} ({bucket} cooldown saved)")
        if not getattr(self.cfg, "continue_on_phase_flood", True):
            raise ex

    async def _call_with_flood(self, coro_factory, phase, item):
        """Execute an async Telegram call; auto-wait short FloodWaits with live countdown, raise long ones."""
        for attempt in range(2):
            if self.progress:
                self.progress.check_cancelled()
            try:
                return await coro_factory()
            except FLOOD_ERRORS as ex:
                secs = int(getattr(ex, "seconds", 0) or 0)
                if attempt == 0 and 0 < secs <= self.cfg.max_auto_wait_seconds and self.progress:
                    self._warn(f"{phase} ({item}): brief FloodWait {secs}s (auto-waited)")
                    await self.progress.wait_with_countdown(secs, item=item)
                    continue
                self.db.commit()
                raise

    def _record_entity(self, d, via):
        is_new = self.db.upsert_entity(d, via)
        if is_new and self.progress:
            self.progress.bump("entities")
        return is_new

    def _record_edge(self, src_id, dst_key, edge_type, dst_id=None):
        is_new = self.db.add_edge(src_id, dst_key, edge_type, dst_id=dst_id)
        if is_new and self.progress:
            self.progress.bump("edges")

    def _ingest(self, tid, user, m, source_kind="post", watched_src=False):
        text = message_text(m)
        link = f"https://t.me/{user}/{m.id}"
        for h in HANDLE.findall(text):
            low = h.lower()
            if low not in SKIP_HANDLES and low != (user or "").lower():
                self.db.add_link(h, tid, priority=self._link_priority(low, watched_src=watched_src))
                if self.progress:
                    self.progress.bump("links")
                ent = self.db.find_entity(h)
                self._record_edge(tid, low, "mentions", dst_id=ent["tg_id"] if ent else None)
        for h in INVITE.findall(text):
            if self.db.add_invite(h, tid, link) and self.progress:
                self.progress.bump("invites")
            self._record_edge(tid, f"+{h}", "invites_to")

        fwd = getattr(m, "fwd_from", None)
        from_id = getattr(fwd, "from_id", None) if fwd else None
        fwd_cid = getattr(from_id, "channel_id", None) if from_id else None
        if fwd_cid and fwd_cid != tid:
            src_row = self.db.find_entity(str(fwd_cid))
            dst_key = src_row["username"].lower() if src_row else f"channel_id:{fwd_cid}"
            self._record_edge(tid, dst_key, "forwards_from", dst_id=src_row["tg_id"] if src_row else None)

        domains = extract_domains(text)
        payments = extract_payment_flags(text)
        if domains or payments:
            self.db.append_indicators(tid, domains=domains, payments=payments)

        f = getattr(m, "file", None)
        fname, fsize = (getattr(f, "name", None), getattr(f, "size", None)) if f else (None, None)
        hit = self.rx.search(f"{getattr(m, 'raw_text', None) or ''} {fname or ''}".lower()) if self.rx else None
        if hit:
            msg_dt = m.date.isoformat() if getattr(m, "date", None) else None
            if self.db.add_evidence(tid, link, hit.group(1), fname, fsize, msg_dt, source_kind=source_kind):
                if self.progress:
                    self.progress.bump("evidence")
                return hit.group(1)
        return None

    # 1) keyword channel/bot discovery (checkpoint ordered) -------------------
    async def discover(self, all_keywords=False):
        if await self._check_cooldown("discover", "search"):
            return
        ordered = self.db.keywords_due(self.keywords)
        cap = getattr(self.cfg, "max_search_keywords", 20)
        if not all_keywords and cap and cap > 0:
            ordered = ordered[:cap]
        if self.progress:
            await self.progress.start_phase("discover", len(ordered), "Starting keyword discovery")
        for idx, kw in enumerate(ordered, 1):
            if self.progress:
                await self.progress.advance(item=f"kw: {kw}", done=idx - 1)
            try:
                res = await self._call_with_flood(
                    lambda kw=kw: self.client(functions.contacts.SearchRequest(q=kw, limit=50)),
                    "discover",
                    f"kw:{kw}",
                )
            except FLOOD_ERRORS as ex:
                return self._handle_phase_flood(ex, "discover", "search", f"kw:{kw}")
            except errors.RPCError as ex:
                if self._is_fatal(ex):
                    raise
                self._warn(f"discover '{kw}' skipped: {type(ex).__name__}")
                if self.progress:
                    await self.progress.advance(item=f"kw: {kw}", done=idx, event=f"Skipped '{kw}'")
                continue
            hits = 0
            for e in (*getattr(res, "chats", ()), *getattr(res, "users", ())):
                d = describe(e)
                if d:
                    hits += 1
                    self._record_entity(d, f"kw:{kw}")
            self.db.mark_keyword_searched(kw, hits)
            self.db.commit()
            if self.progress:
                await self.progress.advance(
                    item=f"kw: {kw}", done=idx, event=f"'{kw}' -> {hits} public results"
                )
            await self._sleep(2.5, 5.0)
        self._phases_completed += 1

    # 2) global public post search (deepscan / optional) ----------------------
    async def discover_global(self):
        if not (hasattr(functions.messages, "SearchGlobalRequest") and hasattr(types, "InputMessagesFilterEmpty")):
            return
        if await self._check_cooldown("global_search", "global_search"):
            return
        queries = self.db.keywords_due(self.keywords)[: self.cfg.max_global_queries]
        if self.progress:
            await self.progress.start_phase("global_search", len(queries), "Scanning global public posts")
        for idx, kw in enumerate(queries, 1):
            if self.progress:
                await self.progress.advance(item=f"global: {kw}", done=idx - 1)
            try:
                res = await self._call_with_flood(
                    lambda kw=kw: self.client(
                        functions.messages.SearchGlobalRequest(
                            q=kw,
                            filter=types.InputMessagesFilterEmpty(),
                            min_date=None,
                            max_date=None,
                            offset_rate=0,
                            offset_peer=types.InputPeerEmpty(),
                            offset_id=0,
                            limit=25,
                        )
                    ),
                    "global_search",
                    f"global:{kw}",
                )
            except FLOOD_ERRORS as ex:
                return self._handle_phase_flood(ex, "global_search", "global_search", f"global:{kw}")
            except errors.RPCError as ex:
                if self._is_fatal(ex):
                    raise
                self._warn(f"global_search '{kw}' skipped: {type(ex).__name__}")
                if self.progress:
                    await self.progress.advance(item=f"global: {kw}", done=idx, event=f"Skipped '{kw}'")
                continue
            chats_by_id = {}
            for e in getattr(res, "chats", ()):
                d = describe(e)
                if d:
                    self._record_entity(d, f"global:{kw}")
                    chats_by_id[d["tg_id"]] = d["username"]
            for e in getattr(res, "users", ()):
                d = describe(e)
                if d:
                    self._record_entity(d, f"global:{kw}")
            ev_hits = 0
            for m in getattr(res, "messages", ()):
                peer = getattr(m, "peer_id", None)
                cid = getattr(peer, "channel_id", None)
                if cid and cid in chats_by_id:
                    if self._ingest(cid, chats_by_id[cid], m, source_kind="global_search"):
                        ev_hits += 1
            self.db.commit()
            if self.progress:
                await self.progress.advance(
                    item=f"global: {kw}", done=idx, event=f"Global '{kw}' -> {ev_hits} post hits"
                )
            await self._sleep(3.0, 5.5)
        self._phases_completed += 1

    # 3) similar / recommended channels discovery -----------------------------
    async def discover_recommendations(self):
        if not hasattr(functions.channels, "GetChannelRecommendationsRequest"):
            return
        if await self._check_cooldown("recommendations", "recommendations"):
            return
        seeds = self.db.to_recommend(self.cfg.max_recommendations)
        if self.progress:
            await self.progress.start_phase("recommendations", len(seeds), "Checking similar channels")
        for idx, r in enumerate(seeds, 1):
            uname = r["username"]
            if self.progress:
                await self.progress.advance(item=f"@{uname}", done=idx - 1)
            target_ref = await self._cached_input_peer(r["tg_id"], "channel") or uname
            try:
                res = await self._call_with_flood(
                    lambda ref=target_ref: self.client(functions.channels.GetChannelRecommendationsRequest(channel=ref)),
                    "recommendations",
                    f"@{uname}",
                )
            except FLOOD_ERRORS as ex:
                return self._handle_phase_flood(ex, "recommendations", "recommendations", f"@{uname}")
            except errors.RPCError as ex:
                if self._is_fatal(ex):
                    raise
                self.db.mark_rec_checked(r["tg_id"])
                self.db.commit()
                if self.progress:
                    await self.progress.advance(item=f"@{uname}", done=idx, event=f"@{uname} skipped")
                continue
            added = 0
            for ch in getattr(res, "chats", ()):
                d = describe(ch)
                if d:
                    if self._record_entity(d, f"rec:@{uname}"):
                        added += 1
                    self._record_edge(r["tg_id"], d["username"].lower(), "recommended", dst_id=d["tg_id"])
            self.db.mark_rec_checked(r["tg_id"])
            self.db.commit()
            if self.progress:
                await self.progress.advance(
                    item=f"@{uname}", done=idx, event=f"@{uname} -> {added} recommended channels"
                )
            await self._sleep(1.5, 3.0)
        self._phases_completed += 1

    # 4) read public posts: evidence + handles + invites + forward edges ------
    async def scan_posts(self, watch_only=False):
        if await self._check_cooldown("scan_posts", "history"):
            return
        targets = self.db.to_scan(self.cfg.rescan_hours, self.cfg.max_channels, watch_only=watch_only)
        if self.progress:
            await self.progress.start_phase("scan_posts", len(targets), "Scanning public posts")
        for idx, r in enumerate(targets, 1):
            tid, user, newest = r["tg_id"], r["username"], r["last_msg_id"]
            kind = r["kind"] if "kind" in r.keys() else "channel"
            watched_src = bool(r["watched"]) if "watched" in r.keys() else False
            if self.progress:
                await self.progress.advance(item=f"@{user}", done=idx - 1)
            target_ref = await self._cached_input_peer(tid, kind) or user

            async def _read_channel():
                nonlocal newest
                hits = 0
                async for m in self.client.iter_messages(
                    target_ref, limit=self.cfg.msgs_per_channel, min_id=r["last_msg_id"]
                ):
                    if self.progress:
                        self.progress.check_cancelled()
                    newest = max(newest, m.id)
                    if self._ingest(tid, user, m, watched_src=watched_src):
                        hits += 1
                return hits

            try:
                hits = await self._call_with_flood(_read_channel, "scan_posts", f"@{user}")
                self.db.mark_scanned(tid, newest)
                self.db.commit()
                if self.progress:
                    await self.progress.advance(
                        item=f"@{user}",
                        done=idx,
                        event=f"@{user} -> {hits} new evidence" if hits else f"@{user} scanned",
                    )
            except FLOOD_ERRORS as ex:
                return self._handle_phase_flood(ex, "scan_posts", "history", f"@{user}")
            except PRIVATE_TARGET_ERRORS as ex:
                err_txt = f"{type(ex).__name__}"
                self.db.record_entity_error(tid, err_txt)
                self.db.mark_scanned(tid, newest)
                self.db.commit()
                self._warn(f"scan_posts @{user}: inaccessible ({err_txt})")
                if self.progress:
                    await self.progress.advance(item=f"@{user}", done=idx, event=f"@{user} inaccessible")
            except (errors.RPCError, ValueError) as ex:
                if self._is_fatal(ex):
                    raise
                err_txt = f"{type(ex).__name__}"
                self.db.record_entity_error(tid, err_txt)
                self.db.commit()
                self._warn(f"scan_posts @{user}: {err_txt}")
                if self.progress:
                    await self.progress.advance(item=f"@{user}", done=idx, event=f"@{user} skipped ({err_txt})")
            await self._sleep(2.0, 4.0)
        self._phases_completed += 1

    # 5) follow t.me handles found in posts (prioritized + rate-limit safe) ---
    async def follow_links(self):
        if await self._check_cooldown("follow_links", "resolve_username"):
            return
        pending = self.db.pending_links(self.cfg.max_links)
        if self.progress:
            await self.progress.start_phase("follow_links", len(pending), "Resolving prioritized handles")
        r_min = getattr(self.cfg, "resolve_delay_min", 6.0)
        r_max = getattr(self.cfg, "resolve_delay_max", 10.0)
        for idx, r in enumerate(pending, 1):
            h = r["handle"]
            if self.progress:
                await self.progress.advance(item=f"@{h}", done=idx - 1)
            note = "already_known"
            if not self.db.find_entity(h):
                src = self.db.one("SELECT username FROM entities WHERE tg_id=?", r["src_id"])
                try:
                    ent = await self._call_with_flood(
                        lambda h=h: self.client.get_entity(h), "follow_links", f"@{h}"
                    )
                    d = describe(ent)
                    if d:
                        self._record_entity(d, f"link:@{src}")
                        if r["src_id"]:
                            self._record_edge(r["src_id"], h.lower(), "mentions", dst_id=d["tg_id"])
                        note = f"resolved_{d['kind']}"
                    else:
                        note = "skipped_person_or_private"
                except FLOOD_ERRORS as ex:
                    return self._handle_phase_flood(ex, "follow_links", "resolve_username", f"@{h}")
                except NOT_FOUND_ERRORS + (ValueError,):
                    note = "not_found"
                except errors.RPCError as ex:
                    if self._is_fatal(ex):
                        raise
                    note = f"rpc:{type(ex).__name__}"
                await self._sleep(r_min, max(r_min, r_max))
            self.db.resolve_link(h, note=note)
            self.db.commit()
            if self.progress:
                await self.progress.advance(item=f"@{h}", done=idx, event=f"@{h}: {note}")
        self._phases_completed += 1

    # 6) private invite links: metadata preview only, never joins -------------
    async def check_invites(self, force=False):
        if await self._check_cooldown("invites", "invites"):
            return
        due = self.db.invites_due(self.cfg.max_invites, 0 if force else self.cfg.rescan_hours)
        if self.progress:
            await self.progress.start_phase("invites", len(due), "Checking private invite previews")
        for idx, r in enumerate(due, 1):
            h = r["hash"]
            tag = f"+{h[:8]}..."
            if self.progress:
                await self.progress.advance(item=tag, done=idx - 1)
            res = None
            err_txt = None
            try:
                res = await self._call_with_flood(
                    lambda h=h: self.client(functions.messages.CheckChatInviteRequest(h)),
                    "invites",
                    tag,
                )
                state = "valid"
            except FLOOD_ERRORS as ex:
                return self._handle_phase_flood(ex, "invites", "invites", tag)
            except DEAD_INVITE as ex:
                state = "dead"
                err_txt = type(ex).__name__
            except errors.RPCError as ex:
                if self._is_fatal(ex):
                    raise
                self._warn(f"invite {tag} skipped: {type(ex).__name__}")
                if self.progress:
                    await self.progress.advance(item=tag, done=idx, event=f"Invite {tag} skipped")
                continue
            info = {}
            if res is not None:
                chat = getattr(res, "chat", None)
                info = {
                    "title": getattr(res, "title", None) or getattr(chat, "title", None),
                    "about": (getattr(res, "about", None) or "")[:500] or None,
                    "members": getattr(res, "participants_count", None),
                    "kind": "channel" if getattr(res, "broadcast", False) else "group",
                }
            old = self.db.set_invite(h, state, err=err_txt, **info)
            if old == "valid" and state == "dead":
                self.changes.append((f"invite +{h[:6]}...", "valid", "dead"))
                if self.progress:
                    self.progress.bump("changes")
            self.db.commit()
            if self.progress:
                await self.progress.advance(item=tag, done=idx, event=f"Invite {tag} -> {state}")
            await self._sleep(2.0, 3.5)
        self._phases_completed += 1

    # 7) public bio, member count & linked discussion chat discovery ----------
    async def enrich(self):
        if await self._check_cooldown("enrich", "enrich"):
            return
        targets = self.db.to_enrich(self.cfg.max_enrich)
        if self.progress:
            await self.progress.start_phase("enrich", len(targets), "Enriching entity bios & linked chats")
        for idx, r in enumerate(targets, 1):
            uname = r["username"]
            if self.progress:
                await self.progress.advance(item=f"@{uname}", done=idx - 1)
            about = members = linked_chat_id = None
            target_ref = await self._cached_input_peer(r["tg_id"], r["kind"]) or uname
            try:
                if r["kind"] == "bot":
                    full_res = await self._call_with_flood(
                        lambda ref=target_ref: self.client(functions.users.GetFullUserRequest(ref)),
                        "enrich",
                        f"@{uname}",
                    )
                    full = full_res.full_user
                    info = getattr(full, "bot_info", None)
                    about = getattr(info, "description", None) or getattr(full, "about", None)
                else:
                    full_res = await self._call_with_flood(
                        lambda ref=target_ref: self.client(functions.channels.GetFullChannelRequest(ref)),
                        "enrich",
                        f"@{uname}",
                    )
                    full = full_res.full_chat
                    about = getattr(full, "about", None)
                    members = getattr(full, "participants_count", None)
                    linked_chat_id = getattr(full, "linked_chat_id", None)
                    for ch in getattr(full_res, "chats", ()):
                        if getattr(ch, "id", None) == linked_chat_id:
                            d = describe(ch)
                            if d:
                                self._record_entity(d, f"linked:@{uname}")
                                self._record_edge(r["tg_id"], d["username"].lower(), "linked_group", dst_id=d["tg_id"])
            except FLOOD_ERRORS as ex:
                return self._handle_phase_flood(ex, "enrich", "enrich", f"@{uname}")
            except errors.RPCError as ex:
                if self._is_fatal(ex):
                    raise
                self._warn(f"enrich @{uname}: {type(ex).__name__}")
            except (ValueError, AttributeError):
                pass
            self.db.set_enriched(r["tg_id"], (about or "")[:500] or None, members, linked_chat_id=linked_chat_id)
            self.db.commit()
            if self.progress:
                await self.progress.advance(item=f"@{uname}", done=idx, event=f"Enriched @{uname}")
            await self._sleep(1.5, 3.0)
        self._phases_completed += 1

    # 8) removal / takedown verification (batched ID checks + cache-first) ---
    @staticmethod
    def _eval_entity_status(tid, e):
        if (
            e is None
            or (CHANNEL_FORBIDDEN and isinstance(e, CHANNEL_FORBIDDEN))
            or (USER_EMPTY and isinstance(e, USER_EMPTY))
        ):
            return "gone", "entity removed or inaccessible"
        if getattr(e, "deleted", False):
            return "gone", "account deleted"
        if e.id != tid:
            return "gone", "username reassigned to another entity"
        if getattr(e, "restricted", False):
            return "restricted", restriction_text(e)
        new_handle = getattr(e, "username", None) or next(
            (u.username for u in (getattr(e, "usernames", None) or []) if getattr(u, "active", False)),
            None,
        )
        if not new_handle:
            return "gone", "public username removed (made private)"
        return "live", ""

    async def _apply_recheck_outcome(self, r, new, why, done_idx):
        tid, name, old = r["tg_id"], r["username"], r["status"]
        if new != old:
            self.db.set_status(tid, new, why)
            self.changes.append((f"@{name}", old, new))
            if self.progress:
                self.progress.bump("changes")
        else:
            self.db.touch_checked(tid)
        self.db.commit()
        if self.progress:
            ev_txt = f"@{name}: {old} -> {new}" if new != old else f"@{name}: still {new}"
            await self.progress.advance(item=f"@{name}", done=done_idx, event=ev_txt)

    async def recheck(self, watch_only=False):
        targets = self.db.to_recheck(self.cfg.max_recheck, watch_only=watch_only)
        if self.progress:
            await self.progress.start_phase("recheck", len(targets), "Verifying takedown status")
        r_min = getattr(self.cfg, "resolve_delay_min", 6.0)
        r_max = getattr(self.cfg, "resolve_delay_max", 10.0)

        cached_channels, cached_bots, uncached = [], [], []
        for r in targets:
            kind = r["kind"] if "kind" in r.keys() else "channel"
            peer = await self._cached_input_peer(r["tg_id"], kind)
            if peer is not None and kind == "bot" and hasattr(functions.users, "GetUsersRequest"):
                cached_bots.append((r, peer))
            elif peer is not None and kind != "bot" and hasattr(functions.channels, "GetChannelsRequest"):
                cached_channels.append((r, peer))
            else:
                uncached.append(r)

        done_idx = 0

        async def _run_batch(items, fetch_fn):
            nonlocal done_idx
            for start in range(0, len(items), 40):
                chunk = items[start : start + 40]
                names = ", ".join(f"@{r['username']}" for r, _ in chunk[:2])
                if len(chunk) > 2:
                    names += f" (+{len(chunk) - 2})"
                if self.progress:
                    await self.progress.advance(item=names, done=done_idx)
                try:
                    by_id = await self._call_with_flood(
                        lambda c=chunk: fetch_fn([p for _, p in c]), "recheck", names
                    )
                except FLOOD_ERRORS as ex:
                    return self._handle_phase_flood(ex, "recheck", "recheck", names)
                except errors.RPCError as ex:
                    if self._is_fatal(ex):
                        raise
                    # Batch poisoned by one bad peer: fall back item-by-item
                    for r, peer in chunk:
                        done_idx += 1
                        try:
                            one_map = await self._call_with_flood(
                                lambda p=peer: fetch_fn([p]), "recheck", f"@{r['username']}"
                            )
                            new, why = self._eval_entity_status(r["tg_id"], one_map.get(r["tg_id"]))
                        except FLOOD_ERRORS as fex:
                            return self._handle_phase_flood(fex, "recheck", "recheck", f"@{r['username']}")
                        except PRIVATE_TARGET_ERRORS as pex:
                            new, why = "gone", f"inaccessible ({type(pex).__name__})"
                        except errors.RPCError as rex:
                            if self._is_fatal(rex):
                                raise
                            self._warn(f"recheck @{r['username']}: {type(rex).__name__}")
                            if self.progress:
                                await self.progress.advance(item=f"@{r['username']}", done=done_idx)
                            continue
                        await self._apply_recheck_outcome(r, new, why, done_idx)
                    await self._sleep(1.0, 2.0)
                    continue

                for r, _ in chunk:
                    done_idx += 1
                    new, why = self._eval_entity_status(r["tg_id"], by_id.get(r["tg_id"]))
                    await self._apply_recheck_outcome(r, new, why, done_idx)
                await self._sleep(1.0, 2.0)
            return True

        async def _fetch_channels(peers):
            res = await self.client(functions.channels.GetChannelsRequest(peers))
            return {c.id: c for c in (getattr(res, "chats", None) or []) if getattr(c, "id", None) is not None}

        async def _fetch_bots(peers):
            users = await self.client(functions.users.GetUsersRequest(peers))
            return {u.id: u for u in (users or []) if getattr(u, "id", None) is not None}

        if cached_channels:
            if await _run_batch(cached_channels, _fetch_channels) is None and self.flood_pauses:
                return
        if cached_bots:
            if await _run_batch(cached_bots, _fetch_bots) is None and self.flood_pauses:
                return

        rem, _ = self.db.cooldown_remaining("resolve_username") if uncached else (0, None)
        if uncached and rem > 0:
            self._warn(f"recheck: {len(uncached)} uncached entity(s) deferred (resolve_username cooldown {fmt_duration(rem)})")
            for r in uncached:
                done_idx += 1
                if self.progress:
                    await self.progress.advance(item=f"@{r['username']}", done=done_idx, event="Deferred (cooldown)")
        else:
            for r in uncached:
                tid, name = r["tg_id"], r["username"]
                done_idx += 1
                if self.progress:
                    await self.progress.advance(item=f"@{name}", done=done_idx - 1)
                try:
                    e = await self._call_with_flood(
                        lambda n=name: self.client.get_entity(n), "recheck", f"@{name}"
                    )
                    new, why = self._eval_entity_status(tid, e)
                except FLOOD_ERRORS as ex:
                    return self._handle_phase_flood(ex, "recheck", "resolve_username", f"@{name}")
                except NOT_FOUND_ERRORS + (ValueError,):
                    new, why = "gone", "username no longer exists"
                except PRIVATE_TARGET_ERRORS as ex:
                    new, why = "gone", f"inaccessible ({type(ex).__name__})"
                except errors.RPCError as ex:
                    if self._is_fatal(ex):
                        raise
                    self._warn(f"recheck @{name}: {type(ex).__name__}")
                    if self.progress:
                        await self.progress.advance(item=f"@{name}", done=done_idx, event=f"@{name} skipped")
                    continue
                await self._apply_recheck_outcome(r, new, why, done_idx)
                await self._sleep(r_min, max(r_min, r_max))
        self._phases_completed += 1

    def _phases_for(self, what):
        if what == "recheck":
            keys = ["recheck", "invites"]
        elif what == "watchscan":
            keys = ["scan_posts", "recheck", "invites"]
        elif what == "deepscan":
            keys = ["discover", "global_search"]
            if self.cfg.enable_recommendations:
                keys.append("recommendations")
            keys += ["enrich", "scan_posts", "follow_links", "invites", "recheck"]
        else:
            keys = ["discover"]
            if self.cfg.enable_global_search:
                keys.append("global_search")
            if self.cfg.enable_recommendations:
                keys.append("recommendations")
            keys += ["enrich", "scan_posts", "follow_links", "invites", "recheck"]
        return [(k, PHASE_LABELS.get(k, k)) for k in keys]

    # ---- full orchestrated run with checkpointing & exact stop diagnostics ---
    async def run_job(self, what, trigger="cli", on_progress=None, progress=None):
        self.db.cleanup_stale_runs()
        run_id = self.db.start_run(what, trigger)
        phases = self._phases_for(what)
        if progress is None:
            progress = ProgressTracker(
                run_id,
                what,
                phases,
                on_update=on_progress,
                min_interval=self.cfg.bot_progress_interval if trigger == "bot" else 0.5,
            )
        else:
            progress.run_id = run_id
        self.progress = progress
        before = self.db.counts()
        stop_info = None

        try:
            if what in ("scan", "deepscan"):
                await self.discover(all_keywords=(what == "deepscan"))
                if what == "deepscan" or self.cfg.enable_global_search:
                    await self.discover_global()
                if self.cfg.enable_recommendations:
                    await self.discover_recommendations()
                await self.enrich()
                await self.scan_posts(watch_only=False)
                await self.follow_links()
                await self.check_invites(force=False)
                await self.recheck(watch_only=False)
            elif what == "watchscan":
                await self.scan_posts(watch_only=True)
                await self.recheck(watch_only=True)
                await self.check_invites(force=True)
            else:
                await self.recheck(watch_only=False)
                await self.check_invites(force=True)

            if self.flood_pauses or self.skipped_cooldowns:
                if self._phases_completed == 0 and self._last_flood_exc is not None:
                    stop_info = classify_error(self._last_flood_exc, *self._last_flood_where)
                else:
                    stop_info = partial_flood_stop(self.flood_pauses, self.skipped_cooldowns)
            else:
                stop_info = completed_stop(len(self.warnings))
        except (BaseException,) as ex:
            self.db.commit()
            if isinstance(ex, (JobCancelledError, KeyboardInterrupt, asyncio.CancelledError)):
                stop_info = classify_error(ex, progress.phase, progress.current_item)
                log.warning("Job %s stopped [%s] at %s (%s)", what, stop_info.code, progress.phase, progress.current_item)
            elif isinstance(ex, FLOOD_ERRORS + AUTH_ERRORS + BANNED_ERRORS + NETWORK_ERRORS + (sqlite3.Error,)):
                stop_info = classify_error(ex, progress.phase, progress.current_item)
                log.warning(
                    "Job %s halted [%s] at %s (%s): %s",
                    what,
                    stop_info.code,
                    progress.phase,
                    progress.current_item,
                    stop_info.title,
                )
            elif isinstance(ex, Exception):
                log.exception("Job %s crashed unexpectedly at %s (%s)", what, progress.phase, progress.current_item)
                stop_info = classify_error(ex, progress.phase, progress.current_item)
            else:
                raise

        snap = await progress.finish(stop_info)
        after = self.db.counts()
        deltas = {k: after[k] - before[k] for k in ("entities", "evidence", "invites", "links", "entity_edges")}
        new_txt = ", ".join(f"+{v} {k}" for k, v in deltas.items() if v) or "nothing new"

        verb = "done" if stop_info.status in ("completed", "partial_flood") else f"stopped ({stop_info.code})"
        parts = [f"{what.upper()} {verb} [{snap.overall_pct}%]: {new_txt}."]
        if stop_info.status != "completed":
            parts.append("Stop Reason (Kaaran):\n" + stop_info.format_block())
        if self.changes:
            parts.append("Status changes:\n" + "\n".join(f"- {n}: {o} -> {s}" for n, o, s in self.changes))
        if self.warnings:
            parts.append("Notices:\n" + "\n".join(f"- {w}" for w in self.warnings[:10]))
            if len(self.warnings) > 10:
                parts.append(f"... +{len(self.warnings) - 10} more notices")
        summary = "\n".join(parts)

        self.db.finish_run(
            run_id,
            stop_info,
            snap.phase,
            snap.current_item,
            snap.overall_pct,
            snap.elapsed_sec,
            summary,
            deltas,
        )
        return JobResult(
            run_id=run_id,
            stop_info=stop_info,
            snapshot=snap,
            summary=summary,
            changes=list(self.changes),
            warnings=list(self.warnings),
        )

    async def job(self, what):
        """Convenience wrapper returning summary text."""
        res = await self.run_job(what, trigger="cli")
        return res.summary
