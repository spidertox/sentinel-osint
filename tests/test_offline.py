"""Comprehensive offline test suite for BreachSentinel (fake Telethon, no network or login required).

Run:
    python3 -m unittest discover -s tests -v
"""
import asyncio
import contextlib
import csv
import io
import json
import os
import re
import sys
import tempfile
import types as T
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


# ------------------------------------------------------------------ fake telethon
class RPCError(Exception):
    pass


class FloodWaitError(RPCError):
    def __init__(self, seconds=30):
        super().__init__(f"flood {seconds}s")
        self.seconds = seconds


class AuthKeyUnregisteredError(RPCError):
    pass


class UserDeactivatedBanError(RPCError):
    pass


class ChannelPrivateError(RPCError):
    pass


class UsernameNotOccupiedError(RPCError):
    pass


class UsernameInvalidError(RPCError):
    pass


class InviteHashExpiredError(RPCError):
    pass


class InviteHashInvalidError(RPCError):
    pass


class AccessTokenInvalidError(RPCError):
    pass


class MessageNotModifiedError(RPCError):
    pass


class User:
    def __init__(self, id, username, bot=False):
        self.id, self.username, self.bot, self.first_name, self.usernames = id, username, bot, "u", None


class Channel:
    def __init__(self, id, username, title, broadcast=True, members=None):
        self.id, self.username, self.title, self.broadcast = id, username, title, broadcast
        self.participants_count, self.usernames = members, None
        self.restricted, self.restriction_reason = False, None


class ChatInvite:
    def __init__(self, title, members, about=None, broadcast=False):
        self.title, self.participants_count, self.about, self.broadcast = title, members, about, broadcast


class _Req:
    def __init__(self, *a, **k):
        self.a, self.k = a, k


def _req(name):
    return type(name, (_Req,), {})


class _Button:
    @staticmethod
    def inline(text, data):
        return T.SimpleNamespace(kind="inline", text=text, data=data)

    @staticmethod
    def text(label, resize=True):
        return T.SimpleNamespace(kind="text", text=label, resize=resize)

    @staticmethod
    def clear():
        return T.SimpleNamespace(kind="clear")


fake = T.ModuleType("telethon")
fake.errors = T.SimpleNamespace(
    RPCError=RPCError,
    FloodWaitError=FloodWaitError,
    AuthKeyUnregisteredError=AuthKeyUnregisteredError,
    UserDeactivatedBanError=UserDeactivatedBanError,
    ChannelPrivateError=ChannelPrivateError,
    UsernameNotOccupiedError=UsernameNotOccupiedError,
    UsernameInvalidError=UsernameInvalidError,
    InviteHashExpiredError=InviteHashExpiredError,
    InviteHashInvalidError=InviteHashInvalidError,
    AccessTokenInvalidError=AccessTokenInvalidError,
    MessageNotModifiedError=MessageNotModifiedError,
)
fake.functions = T.SimpleNamespace(
    contacts=T.SimpleNamespace(SearchRequest=_req("SearchRequest")),
    channels=T.SimpleNamespace(
        GetFullChannelRequest=_req("GetFullChannelRequest"),
        GetChannelsRequest=_req("GetChannelsRequest"),
        GetChannelRecommendationsRequest=_req("GetChannelRecommendationsRequest"),
    ),
    users=T.SimpleNamespace(
        GetFullUserRequest=_req("GetFullUserRequest"),
        GetUsersRequest=_req("GetUsersRequest"),
    ),
    messages=T.SimpleNamespace(
        CheckChatInviteRequest=_req("CheckChatInviteRequest"),
        SearchGlobalRequest=_req("SearchGlobalRequest"),
    ),
)
fake.types = T.SimpleNamespace(
    User=User,
    Channel=Channel,
    PeerChannel=lambda cid: T.SimpleNamespace(channel_id=cid),
    PeerUser=lambda uid: T.SimpleNamespace(user_id=uid),
    InputMessagesFilterEmpty=lambda: T.SimpleNamespace(),
    InputPeerEmpty=lambda: T.SimpleNamespace(),
)
fake.events = T.SimpleNamespace(
    NewMessage=lambda pattern=None, func=None: T.SimpleNamespace(kind="msg", pattern=pattern, func=func),
    CallbackQuery=lambda: T.SimpleNamespace(kind="cb"),
)
fake.Button = _Button
fake.TelegramClient = object
sys.modules["telethon"] = fake

import main as main_mod  # noqa: E402
from sentinel import banner, config, reports, scoring, util  # noqa: E402
from sentinel import scanner as scanner_mod  # noqa: E402
from sentinel.bot import ControlBot  # noqa: E402
from sentinel.db import DB, ts  # noqa: E402
from sentinel.scanner import Scanner, describe, keyword_regex  # noqa: E402


async def _instant(*a, **k):
    return None


scanner_mod.nap = _instant


class Msg:
    def __init__(self, id, text="", fname=None, fsize=None, urls=(), buttons=(), fwd_channel_id=None, peer_cid=None):
        self.id, self.raw_text = id, text
        self.file = T.SimpleNamespace(name=fname, size=fsize) if fname else None
        self.entities = [T.SimpleNamespace(url=u) for u in urls]
        rows = [T.SimpleNamespace(buttons=[T.SimpleNamespace(url=u) for u in buttons])] if buttons else []
        self.reply_markup = T.SimpleNamespace(rows=rows) if rows else None
        self.date = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
        self.fwd_from = (
            T.SimpleNamespace(from_id=T.SimpleNamespace(channel_id=fwd_channel_id)) if fwd_channel_id else None
        )
        self.peer_id = T.SimpleNamespace(channel_id=peer_cid) if peer_cid else None


class World:
    def __init__(self):
        self.search = {}
        self.global_search = {}
        self.recs = {}
        self.ents = {}
        self.history = {}
        self.about = {}
        self.linked = {}
        self.invites = {}
        self.flood_hist = {}
        self.flood_search = {}
        self.flood_resolve = {}
        self.cached_ids = set()
        self.auth_fail_on = set()
        self.ban_fail_on = set()
        self.net_fail_on = set()
        self.private_hist = set()
        self.delay = 0
        self.authorized = True

    def add(self, ent, history=(), about=None, linked_ent=None, cached=False):
        key = ent.username.lower()
        self.ents[key] = ent
        self.history[key] = sorted(history, key=lambda m: -m.id)
        if about:
            self.about[key] = about
        if linked_ent:
            self.linked[key] = linked_ent
            self.ents[linked_ent.username.lower()] = linked_ent
        if cached:
            self.cached_ids.add(ent.id)


class FakeClient:
    def __init__(self, world):
        self.w = world
        self.search_calls = []
        self.resolve_calls = []
        self.get_channels_calls = 0
        self.connected = True
        self.connect_calls = 0
        self.fail_batch_once = False

    def is_connected(self):
        return self.connected

    async def connect(self):
        self.connect_calls += 1
        self.connected = True

    async def is_user_authorized(self):
        return self.w.authorized

    def _find_by_id(self, tid):
        for e in self.w.ents.values():
            if e.id == tid:
                return e
        return None

    def _key(self, ref):
        if isinstance(ref, str):
            return ref.lower()
        tid = getattr(ref, "channel_id", None) or getattr(ref, "user_id", None)
        e = self._find_by_id(tid)
        return e.username.lower() if e else str(tid)

    async def get_input_entity(self, peer):
        tid = getattr(peer, "channel_id", None) or getattr(peer, "user_id", None)
        if tid in self.w.cached_ids:
            return peer
        raise ValueError(f"not in local session cache: {tid}")

    async def __call__(self, req):
        n = type(req).__name__
        if n == "SearchRequest":
            q = req.k["q"]
            self.search_calls.append(q)
            if q in self.w.auth_fail_on:
                raise AuthKeyUnregisteredError("session revoked")
            if q in self.w.ban_fail_on:
                raise UserDeactivatedBanError("banned")
            if q in self.w.net_fail_on:
                raise ConnectionError("network unreachable")
            if q in self.w.flood_search:
                secs = self.w.flood_search.pop(q)
                raise FloodWaitError(secs)
            if self.w.delay:
                await asyncio.sleep(self.w.delay)
            found = self.w.search.get(q, [])
            return T.SimpleNamespace(
                chats=[e for e in found if isinstance(e, Channel)],
                users=[e for e in found if isinstance(e, User)],
            )
        if n == "SearchGlobalRequest":
            q = req.k["q"]
            ents, msgs = self.w.global_search.get(q, ([], []))
            return T.SimpleNamespace(
                chats=[e for e in ents if isinstance(e, Channel)],
                users=[e for e in ents if isinstance(e, User)],
                messages=msgs,
            )
        if n == "GetChannelRecommendationsRequest":
            ch = self._key(req.k["channel"])
            return T.SimpleNamespace(chats=self.w.recs.get(ch, []))
        if n == "GetFullChannelRequest":
            key = self._key(req.a[0])
            linked = self.w.linked.get(key)
            full = T.SimpleNamespace(
                about=self.w.about.get(key),
                participants_count=None,
                linked_chat_id=linked.id if linked else None,
            )
            return T.SimpleNamespace(full_chat=full, chats=[linked] if linked else [])
        if n == "GetFullUserRequest":
            key = self._key(req.a[0])
            info = T.SimpleNamespace(description=self.w.about.get(key))
            return T.SimpleNamespace(full_user=T.SimpleNamespace(about=None, bot_info=info))
        if n == "GetChannelsRequest":
            self.get_channels_calls += 1
            peers = req.a[0]
            if self.fail_batch_once and len(peers) > 1:
                self.fail_batch_once = False
                raise ChannelPrivateError("batch poisoned")
            chats = [e for p in peers if (e := self._find_by_id(p.channel_id)) is not None]
            return T.SimpleNamespace(chats=chats)
        if n == "GetUsersRequest":
            peers = req.a[0]
            return [e for p in peers if (e := self._find_by_id(p.user_id)) is not None]
        if n == "CheckChatInviteRequest":
            v = self.w.invites.get(req.a[0], InviteHashExpiredError())
            if isinstance(v, Exception):
                raise v
            return v
        raise AssertionError(f"unexpected request {n}")

    async def get_entity(self, name):
        key = name.lower()
        self.resolve_calls.append(key)
        if key in self.w.flood_resolve:
            secs = self.w.flood_resolve.pop(key)
            raise FloodWaitError(secs)
        if key not in self.w.ents:
            raise ValueError(f"Cannot find any entity corresponding to {name!r}")
        return self.w.ents[key]

    async def iter_messages(self, name, limit=None, min_id=0):
        key = self._key(name)
        if self.w.delay:
            await asyncio.sleep(self.w.delay)
        if key in self.w.private_hist:
            raise ChannelPrivateError("private")
        if key in self.w.flood_hist:
            secs = self.w.flood_hist.pop(key)
            raise FloodWaitError(secs)
        for m in [m for m in self.w.history.get(key, []) if m.id > min_id][:limit]:
            yield m


class FakeBotMsg:
    def __init__(self, mid, chat_id, text, buttons=None):
        self.id = mid
        self.chat_id = chat_id
        self.text = text
        self.buttons = buttons


class FakeBotClient:
    def __init__(self):
        self.handlers = []
        self.sent = []
        self.edits = []
        self.files = []
        self._next_id = 100

    def add_event_handler(self, cb, builder):
        self.handlers.append((cb, builder))

    async def send_message(self, chat, text, **k):
        self._next_id += 1
        msg = FakeBotMsg(self._next_id, chat, text, buttons=k.get("buttons"))
        self.sent.append(msg)
        return msg

    async def edit_message(self, chat, msg_id, text, **k):
        self.edits.append((chat, msg_id, text, k.get("buttons")))
        for m in self.sent:
            if m.id == msg_id:
                m.text = text
                m.buttons = k.get("buttons")

    async def send_file(self, chat, path, **k):
        self.files.append((chat, path))


class Ev:
    def __init__(self, text, sender=42, private=True):
        self.raw_text = text
        self.sender_id = sender
        self.is_private = private
        self.chat_id = 7
        self.id = 1
        self.replies = []
        self.reply_buttons = []
        self.pattern_match = None

    async def reply(self, text, **k):
        self.replies.append(text)
        self.reply_buttons.append(k.get("buttons"))


class CbEv:
    def __init__(self, data, sender=42, private=True):
        self.data = data
        self.sender_id = sender
        self.is_private = private
        self.answers = []
        self.edits = []

    async def answer(self, text, alert=False):
        self.answers.append((text, alert))

    async def edit(self, text, **k):
        self.edits.append(text)


async def fire(app, text, sender=42, private=True):
    ev = Ev(text, sender, private)
    for cb, b in app.bot.handlers:
        if getattr(b, "kind", None) == "msg":
            m = re.match(b.pattern, text)
            if m and b.func(ev):
                ev.pattern_match = m
                await cb(ev)
                break
    return ev.replies


async def fire_cb(app, data, sender=42, private=True):
    ev = CbEv(data, sender, private)
    for cb, b in app.bot.handlers:
        if getattr(b, "kind", None) == "cb":
            await cb(ev)
            break
    return ev


def run(coro):
    return asyncio.run(coro)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.cfg = config.Settings(
            api_id=1,
            api_hash="x",
            bot_token="t",
            owner_id=42,
            data_dir=self.dir,
            auto_scan_hours=0,
            rescan_hours=24,
            max_channels=10,
            msgs_per_channel=50,
            max_links=10,
            max_invites=10,
            max_enrich=10,
            max_recheck=10,
            alert_min_score=35,
            enable_global_search=False,
            enable_recommendations=True,
            max_auto_wait_seconds=10,
            resolve_delay_min=0.0,
            resolve_delay_max=0.0,
            continue_on_phase_flood=True,
            bot_progress_interval=0.0,
            cli_banner=False,
        )
        self.db = DB(self.dir / "t.db")
        self.addCleanup(self.db.c.close)
        self.w = World()
        self.kws = ["leak", "lookup", "aadhaar"]

    def scanner(self):
        return Scanner(FakeClient(self.w), self.db, self.cfg, self.kws)

    def seed(self, ent, history=(), about=None, linked_ent=None):
        self.w.add(ent, history, about, linked_ent=linked_ent)
        self.db.upsert_entity(describe(ent), "test")
        self.db.commit()


class ScannerSuperpowerTests(Base):
    def test_discover_and_checkpoint_resume(self):
        self.cfg.continue_on_phase_flood = False
        self.w.search["leak"] = [Channel(1, "leakzone", "Leak Zone", members=5000)]
        self.w.search["lookup"] = [User(2, "lookup_bot", bot=True), User(3, "normal_user")]
        self.w.search["aadhaar"] = [Channel(4, "aadhaar_hub", "Aadhaar Hub", members=12000)]
        # Simulate FloodWait > max_auto_wait_seconds on second keyword 'lookup'
        self.w.flood_search["lookup"] = 120
        sc1 = self.scanner()
        res1 = run(sc1.run_job("scan", trigger="cli"))
        self.assertEqual(res1.stop_info.status, "paused_flood")
        self.assertEqual(res1.stop_info.code, "FLOOD_WAIT")
        self.assertIn("Stop Reason (Kaaran)", res1.summary)
        self.assertIsNotNone(self.db.find_entity("leakzone"))
        self.db.clear_cooldowns()

        # Next run should pick up unsearched keywords ('lookup', 'aadhaar') first!
        fc = FakeClient(self.w)
        sc2 = Scanner(fc, self.db, self.cfg, self.kws)
        res2 = run(sc2.run_job("scan", trigger="cli"))
        self.assertEqual(res2.stop_info.status, "completed")
        self.assertEqual(fc.search_calls[:2], ["lookup", "aadhaar"])
        self.assertIsNotNone(self.db.find_entity("lookup_bot"))
        self.assertIsNotNone(self.db.find_entity("aadhaar_hub"))
        self.assertIsNone(self.db.find_entity("normal_user"))

    def test_resolve_flood_continues_invites_enrich_recheck_and_saves_cooldown(self):
        chan = Channel(10, "leakzone", "Leak Zone", members=25000)
        self.seed(
            chan,
            [
                Msg(3, "spam @random_promo_user and @gdealer_simferopol_bot and @leak_lookup_bot"),
                Msg(2, "vip", urls=["https://t.me/+AbCdEfGhIjKlMnOpQrSt"]),
            ],
            about="aadhaar database",
        )
        self.w.cached_ids.add(10)
        self.w.ents["leak_lookup_bot"] = User(11, "leak_lookup_bot", bot=True)
        self.w.flood_resolve["gdealer_simferopol_bot"] = 3055
        self.w.invites["AbCdEfGhIjKlMnOpQrSt"] = ChatInvite("VIP Leak Group", 7000, "aadhaar")

        fc = FakeClient(self.w)
        res = run(Scanner(fc, self.db, self.cfg, self.kws).run_job("scan", trigger="cli"))
        # 1. Prioritized handle leak_lookup_bot resolved FIRST before random handles!
        self.assertEqual(fc.resolve_calls[0], "leak_lookup_bot")
        self.assertIsNotNone(self.db.find_entity("leak_lookup_bot"))
        # 2. follow_links hit 3055s FloodWait on gdealer_simferopol_bot, saved cooldown, and STILL finished invites & enrich!
        self.assertEqual(res.stop_info.status, "partial_flood")
        self.assertEqual(res.stop_info.code, "PARTIAL_FLOOD_WAIT")
        self.assertEqual(self.db.find_invite("AbCdEfGhIjKlMnOpQrSt")["state"], "valid")
        self.assertEqual(self.db.find_entity("leakzone")["enriched"], 1)
        rem, _ = self.db.cooldown_remaining("resolve_username")
        self.assertGreater(rem, 3000)

        # 3. Subsequent scan skips follow_links automatically without hitting ResolveUsernameRequest!
        fc2 = FakeClient(self.w)
        res2 = run(Scanner(fc2, self.db, self.cfg, self.kws).run_job("scan", trigger="cli"))
        self.assertEqual(fc2.resolve_calls, [])
        self.assertTrue(any("cooldown active" in w for w in res2.warnings))

    def test_recheck_uses_cached_peers_without_resolve_username(self):
        c1 = Channel(20, "alive_cached_1", "Alive 1", members=1000)
        c2 = Channel(22, "alive_cached_2", "Alive 2", members=2000)
        bot = User(21, "bot_cached", bot=True)
        self.seed(c1)
        self.seed(c2)
        self.seed(bot)
        self.w.cached_ids.update({20, 21, 22})
        fc = FakeClient(self.w)
        fc.fail_batch_once = True  # exercises batch fallback too!
        res = run(Scanner(fc, self.db, self.cfg, self.kws).run_job("recheck", trigger="cli"))
        self.assertEqual(res.stop_info.status, "completed")
        self.assertEqual(fc.resolve_calls, [])  # ZERO ResolveUsernameRequest calls!
        # Without batch failure, multiple channels take 1 GetChannelsRequest call
        fc2 = FakeClient(self.w)
        run(Scanner(fc2, self.db, self.cfg, self.kws).run_job("recheck", trigger="cli"))
        self.assertEqual(fc2.get_channels_calls, 1)

    def test_interruptible_sleep_wakes_immediately_on_stop(self):
        from sentinel.progress import ProgressTracker
        import time

        async def go():
            pt = ProgressTracker(1, "scan", [("discover", "Discovery")])
            t0 = time.monotonic()

            async def trigger():
                await asyncio.sleep(0.03)
                pt.request_stop("instant stop")

            with self.assertRaises(scanner_mod.JobCancelledError):
                await asyncio.gather(pt.sleep(5.0), trigger())
            self.assertLess(time.monotonic() - t0, 0.5)

        run(go())

    def test_enrich_before_scan_scans_linked_group_in_same_run(self):
        linked_grp = Channel(101, "leakzone_chat", "LeakZone Chat", broadcast=False, members=3000)
        self.w.add(linked_grp, [Msg(7, "aadhaar leak in linked chat", "chat_dump.sqlite3", 5_000_000)])
        chan = Channel(10, "leakzone", "Leak Zone", members=25000)
        self.seed(chan, [], about="aadhaar", linked_ent=linked_grp)
        res = run(self.scanner().run_job("scan", trigger="cli"))
        self.assertEqual(res.stop_info.status, "completed")
        self.assertEqual(len(self.db.evidence_for(101)), 1)

    def test_short_flood_auto_waits_and_continues(self):
        self.seed(Channel(10, "datashop", "Data Shop"), [Msg(1, "fresh leak", "db.sql", 20_000_000)])
        self.w.flood_hist["datashop"] = 1  # <= max_auto_wait_seconds (10)
        sc = self.scanner()
        with mock.patch("sentinel.progress.asyncio.sleep", _instant):
            res = run(sc.run_job("scan", trigger="cli"))
        self.assertEqual(res.stop_info.status, "completed")
        self.assertEqual(self.db.counts()["evidence"], 1)
        self.assertTrue(any("auto-waited" in w for w in res.warnings))

    def test_exact_stop_reasons_for_auth_ban_and_network(self):
        self.cfg.continue_on_phase_flood = False
        self.w.auth_fail_on.add("leak")
        r_auth = run(self.scanner().run_job("scan"))
        self.assertEqual(r_auth.stop_info.code, "SESSION_INVALID")
        self.assertIn("login", r_auth.stop_info.remedy)

        self.w.auth_fail_on.clear()
        self.w.ban_fail_on.add("leak")
        r_ban = run(self.scanner().run_job("scan"))
        self.assertEqual(r_ban.stop_info.code, "ACCOUNT_RESTRICTED")

        self.w.ban_fail_on.clear()
        self.w.net_fail_on.add("leak")
        r_net = run(self.scanner().run_job("scan"))
        self.assertEqual(r_net.stop_info.code, "NETWORK_ERROR")

        runs = self.db.recent_runs(5)
        self.assertEqual([r["stop_code"] for r in runs], ["NETWORK_ERROR", "ACCOUNT_RESTRICTED", "SESSION_INVALID"])

    def test_deepscan_global_recommendations_forwards_linked_and_attribution(self):
        upstream = Channel(99, "wholesaler_db", "Wholesaler", members=8000)
        linked_grp = Channel(101, "leakzone_chat", "LeakZone Chat", broadcast=False, members=3000)
        chan = Channel(10, "leakzone", "Leak Zone", members=25000)
        rec_chan = Channel(55, "mirror_leak", "Mirror Leak", members=4000)

        self.seed(upstream)
        self.seed(
            chan,
            [
                Msg(
                    5,
                    "aadhaar leak dump https://mega.nz/file/abc TRC20 TAbCdEfGhIjKlMnOpQrStUvWxYz1234567",
                    "india_users.sql",
                    120_000_000,
                    fwd_channel_id=99,
                ),
                Msg(4, "backup t.me/backup_x", urls=["https://t.me/+AbCdEfGhIjKlMnOpQrSt"]),
            ],
            about="aadhaar lookup database",
            linked_ent=linked_grp,
        )
        self.w.recs["leakzone"] = [rec_chan]
        self.w.invites["AbCdEfGhIjKlMnOpQrSt"] = ChatInvite("VIP Dump Group", 5000, "aadhaar")
        g_chan = Channel(77, "hidden_leak_post", "News", members=1000)
        self.w.global_search["leak"] = (
            [g_chan],
            [Msg(88, "secret leak combo", "combo.txt", 5_000_000, peer_cid=77)],
        )

        res = run(self.scanner().run_job("deepscan", trigger="cli"))
        self.assertEqual(res.stop_info.status, "completed")
        self.assertIsNotNone(self.db.find_entity("mirror_leak"))
        self.assertIsNotNone(self.db.find_entity("leakzone_chat"))
        self.assertIsNotNone(self.db.find_entity("hidden_leak_post"))

        ent = self.db.find_entity("leakzone")
        self.assertIn("mega.nz", ent["ext_domains"])
        self.assertIn("trc20", ent["payment_flags"])
        out_edges, _ = self.db.edges_for(10, "leakzone")
        edge_types = {e["edge_type"] for e in out_edges}
        self.assertTrue({"forwards_from", "linked_group", "recommended", "invites_to", "mentions"} <= edge_types)


class ScoringAndReportsTests(Base):
    def test_explainable_score_templates_watchlist_ignore_and_exports(self):
        bad = Channel(30, "datashop", '=HYPERLINK("http://x","win")', members=60000)
        good = Channel(31, "python_news", "Python Tutorials", members=50000)
        self.seed(
            bad,
            [Msg(2, "aadhaar leak dump", "db.sql", 150_000_000), Msg(1, "pan lookup")],
            about="aadhaar pan database",
        )
        self.seed(good, [Msg(1, "database design tutorial")])
        run(self.scanner().run_job("scan"))

        # Watch & ignore workflow
        self.assertTrue(self.db.set_flag("datashop", "watched", True))
        self.assertTrue(self.db.set_flag("python_news", "ignored", True))
        ranked = reports.ranked(self.db, self.kws)
        self.assertEqual([r["username"] for _, r in ranked], ["datashop"])
        self.assertGreaterEqual(ranked[0][0], 50)
        self.assertIn(scoring.severity_label(ranked[0][0]), ("HIGH", "CRITICAL"))

        # Detail & Graph & Search & Templates
        det = reports.detail_text(self.db, "@datashop", self.kws)
        self.assertIn("INTELLIGENCE DOSSIER", det)
        self.assertIn("db.sql", det)
        self.assertIn("abuse@telegram.org", reports.report(self.db, "datashop", self.kws, template="telegram"))
        self.assertIn("CERT-In", reports.report(self.db, "datashop", self.kws, template="certin"))
        self.assertIn("datashop", reports.search_text(self.db, self.kws, "db.sql"))

        # Exports: CSV formula safety, JSON structure, HTML XSS escaping
        paths = reports.export_all(self.db, self.kws, self.dir / "ex", fmt="all")
        csv_ent = [p for p in paths if p.name.startswith("entities_")][0]
        json_p = [p for p in paths if p.suffix == ".json"][0]
        html_p = [p for p in paths if p.suffix == ".html"][0]

        with csv_ent.open(encoding="utf-8") as f:
            rows = list(csv.reader(f))
        t_idx = rows[0].index("title")
        self.assertTrue(any(r[t_idx].startswith("'=") for r in rows[1:]))

        jdata = json.loads(json_p.read_text(encoding="utf-8"))
        self.assertEqual(len(jdata["entities"]), 2)
        hdata = html_p.read_text(encoding="utf-8")
        self.assertIn("BreachSentinel Intelligence Report", hdata)
        self.assertIn("=HYPERLINK(&quot;http://x&quot;,&quot;win&quot;)", hdata)

    def test_recheck_status_history_and_html_xss_escape(self):
        alive = Channel(20, "alive_ch", "Alive")
        gone = Channel(21, "gone_ch", "Gone")
        restr = Channel(22, "restr_ch", "<script>alert(1)</script>")
        restr.restricted = True
        restr.restriction_reason = [T.SimpleNamespace(platform="all", reason="terms")]
        self.seed(alive)
        self.seed(restr)
        self.db.upsert_entity(describe(gone), "test")
        h = "H" * 16 + "xy"
        self.db.add_invite(h, 20, "https://t.me/alive_ch/1")
        self.w.invites[h] = ChatInvite("VIP Group", 10)
        run(self.scanner().check_invites())
        del self.w.invites[h]

        res = run(self.scanner().run_job("recheck"))
        self.assertEqual(res.stop_info.status, "completed")
        status = {r["username"]: r["status"] for r in self.db.all("SELECT username, status FROM entities")}
        self.assertEqual(status, {"alive_ch": "live", "gone_ch": "gone", "restr_ch": "restricted"})
        self.assertIn("terms", self.db.find_entity("restr_ch")["notes"])
        self.assertIn("gone_ch", reports.changes_text(self.db))
        html_p = reports.export_html(self.db, self.kws, self.dir / "ex2")
        hdata = html_p.read_text(encoding="utf-8")
        self.assertNotIn("<script>alert(1)</script>", hdata)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", hdata)

    def test_keyword_regex_whole_word(self):
        rx = keyword_regex(["logs", "leak"])
        self.assertIsNone(rx.search("my blogs about cooking"))
        self.assertIsNone(rx.search("leaky bucket"))
        self.assertEqual(rx.search("fresh leaks daily").group(1), "leak")
        self.assertEqual(rx.search("leak2026.csv").group(1), "leak")
        self.assertEqual(rx.search("leaks2026.csv").group(1), "leak")
        self.assertIsNone(keyword_regex([]))

    def test_db_null_evidence_date_and_stale_run_cleanup(self):
        self.seed(Channel(88, "nulltest", "Null Test"))
        self.db.add_evidence(88, "https://t.me/nulltest/1", "leak", None, None, "2026-12-10T10:00:00+00:00")
        self.db.add_evidence(88, "https://t.me/nulltest/2", "leak", None, None, None)
        ent = self.db.find_entity("nulltest")
        self.assertIsNotNone(ent["last_evidence_at"])
        stale_id = self.db.start_run("scan", "bot")
        self.assertEqual(self.db.cleanup_stale_runs(), 1)
        row = self.db.all("SELECT * FROM scan_runs WHERE id=?", stale_id)[0]
        self.assertEqual(row["stop_code"], "PROCESS_INTERRUPTED")


class BotLiveProgressTests(Base):
    def make_bot(self):
        app = ControlBot(self.cfg, self.db, FakeClient(self.w), FakeBotClient(), self.kws)
        app.register()
        return app

    def test_owner_gating_and_myid(self):
        async def go():
            app = self.make_bot()
            self.assertIsNone(app.bot.parse_mode)
            self.assertEqual(await fire(app, "/myid", sender=99), ["99"])
            self.assertEqual(await fire(app, "/scan", sender=99), [])
            self.assertEqual(await fire(app, "/top", private=False), [])
            self.assertIn("BreachSentinel Control Bot", (await fire(app, "/help"))[0])

        run(go())

    def test_live_bot_progress_bar_updates_and_completes(self):
        async def go():
            chan = Channel(1, "leakzone", "Leak Zone", members=20000)
            self.w.search["leak"] = [chan]
            self.w.add(
                chan,
                [
                    Msg(3, "fresh aadhaar leak", "dump.csv", 15_000_000),
                    Msg(2, "vip", urls=["https://t.me/+AbCdEfGhIjKlMnOpQrSt"]),
                ],
                about="aadhaar lookup database",
            )
            self.w.invites["AbCdEfGhIjKlMnOpQrSt"] = ChatInvite("Aadhaar Leak Group", 7000)
            app = self.make_bot()
            replies = await fire(app, "/scan")
            # Live message was sent and edited multiple times!
            self.assertGreaterEqual(len(app.bot.sent), 1)
            self.assertGreaterEqual(len(app.bot.edits), 3)
            final_card = app.bot.sent[0].text
            self.assertIn("COMPLETED", final_card)
            self.assertIn("100%", final_card)
            self.assertIn("Entities: +1", final_card)
            self.assertIn("Evidence: +1", final_card)
            self.assertIsNone(app.bot.sent[0].buttons)  # buttons cleared after finish
            # Follow-up high-risk alert delivered
            self.assertTrue(any("High-risk new discoveries" in r for r in replies))
            # Check /status and /history and /health
            self.assertIn("completed", (await fire(app, "/history"))[0])
            self.assertIn("System Idle", (await fire(app, "/status"))[0])
            self.assertIn("authorized", (await fire(app, "/health"))[0])

        run(go())

    def test_live_stop_button_and_stop_command_show_exact_reason(self):
        async def go():
            self.w.delay = 0.04
            self.w.search["leak"] = [Channel(1, "ch1", "Ch1")]
            self.w.search["lookup"] = [Channel(2, "ch2", "Ch2")]
            app = self.make_bot()

            async def stopper():
                await asyncio.sleep(0.02)
                st_reply = await fire(app, "/status")
                self.assertIn("RUNNING", st_reply[0])
                cb = await fire_cb(app, b"bs_stop")
                self.assertIn(("Stopping safely...", False), cb.answers)

            await asyncio.gather(fire(app, "/scan"), stopper())
            final_card = app.bot.sent[0].text
            self.assertIn("STOPPED BY OWNER", final_card)
            self.assertIn("STOP REASON (KAARAN)", final_card)
            self.assertIn("USER_CANCELLED", final_card)

        run(go())

    def test_flood_wait_in_bot_shows_exact_stop_reason_on_progress_card(self):
        async def go():
            self.cfg.continue_on_phase_flood = False
            self.w.flood_search["lookup"] = 300
            app = self.make_bot()
            await fire(app, "/scan")
            final_card = app.bot.sent[0].text
            self.assertIn("PAUSED (RATE LIMIT)", final_card)
            self.assertIn("FLOOD_WAIT", final_card)
            self.assertIn("5m 00s", final_card)
            self.assertIn("Next Step:", final_card)
            self.assertIn("search", (await fire(app, "/cooldowns"))[0])
            self.assertIn("Cleared 1", (await fire(app, "/clearcooldowns"))[0])

        run(go())

    def test_partial_flood_in_bot_finishes_other_phases_and_reports_reason(self):
        async def go():
            chan = Channel(10, "leakzone", "Leak Zone", members=20000)
            self.seed(chan, [Msg(2, "check @gdealer_simferopol_bot", urls=["https://t.me/+AbCdEfGhIjKlMnOpQrSt"])])
            self.w.cached_ids.add(10)
            self.w.flood_resolve["gdealer_simferopol_bot"] = 3055
            self.w.invites["AbCdEfGhIjKlMnOpQrSt"] = ChatInvite("VIP Leak", 5000, "aadhaar")
            app = self.make_bot()
            await fire(app, "/scan")
            final_card = app.bot.sent[0].text
            self.assertIn("COMPLETED (RATE-LIMIT PAUSE)", final_card)
            self.assertIn("PARTIAL_FLOOD_WAIT", final_card)
            self.assertIn("50m 55s", final_card)
            self.assertIn("gdealer_simferopol_bot", final_card)
            self.assertIn("resolve_username", (await fire(app, "/health"))[0])

        run(go())

    def test_bot_watch_ignore_detail_graph_bulkreport(self):
        async def go():
            self.seed(Channel(10, "leakch", "Leak Channel", members=15000), [Msg(1, "aadhaar leak", "a.csv", 5_000_000)])
            self.db.add_edge(10, "mirror_ch", "mentions")
            self.db.commit()
            app = self.make_bot()
            self.assertEqual(await fire(app, "/watch leakch"), ["added to watchlist"])
            self.assertIn("leakch", (await fire(app, "/watchlist"))[0])
            self.assertIn("INTELLIGENCE DOSSIER", (await fire(app, "/detail leakch"))[0])
            self.assertIn("mirror_ch", (await fire(app, "/graph leakch"))[0])
            await fire(app, "/bulkreport 5 certin")
            self.assertEqual(len(app.bot.files), 1)
            self.assertEqual(await fire(app, "/ignore leakch"), ["ignored (false positive suppressed)"])
            self.assertIn("leakch", (await fire(app, "/ignored"))[0])

        run(go())

    def test_bot_reconnect_escalation_errors_and_backup(self):
        async def go():
            chan = Channel(50, "esc_ch", "Esc", members=60000)
            self.seed(chan, [Msg(1, "leak", "a.csv", 2_000_000)], about="aadhaar database")
            fc = FakeClient(self.w)
            fc.connected = False
            app = ControlBot(self.cfg, self.db, fc, FakeBotClient(), self.kws)
            app.register()
            # Scan 1: triggers auto-reconnect and alerts once
            replies1 = await fire(app, "/scan")
            self.assertEqual(fc.connect_calls, 1)
            self.assertTrue(any("High-risk new discoveries" in r for r in replies1))
            # Add massive dump to escalate score >= 75 CRITICAL
            self.w.history["esc_ch"].extend([
                Msg(2, "aadhaar leak", "b.sql", 120_000_000),
                Msg(3, "aadhaar leak", "c.sql", 120_000_000),
                Msg(4, "aadhaar leak", "d.sql", 120_000_000),
                Msg(5, "aadhaar leak", "e.sql", 120_000_000),
            ])
            self.db.c.execute("UPDATE entities SET last_scanned=NULL WHERE tg_id=50")
            self.db.commit()
            replies2 = await fire(app, "/scan")
            self.assertTrue(any("ESCALATED to CRITICAL" in r for r in replies2))
            # Error reporting & DB backup commands
            self.db.record_entity_error(50, "ChannelPrivateError")
            self.db.commit()
            self.assertIn("ChannelPrivateError", (await fire(app, "/errors"))[0])
            await fire(app, "/backup")
            self.assertEqual(len(app.bot.files), 1)
            self.assertTrue(Path(app.bot.files[0][1]).exists())

        run(go())

    def test_watchscan_and_keyword_commands(self):
        async def go():
            w_ch = Channel(40, "watched_ch", "Watched")
            u_ch = Channel(41, "other_ch", "Other")
            self.seed(w_ch, [Msg(1, "aadhaar leak")])
            self.seed(u_ch, [Msg(1, "aadhaar leak")])
            self.db.set_flag("watched_ch", "watched", True)
            app = self.make_bot()
            await fire(app, "/watchscan")
            self.assertEqual(len(self.db.evidence_for(40)), 1)
            self.assertEqual(len(self.db.evidence_for(41)), 0)
            with mock.patch.object(config, "KEYWORDS_FILE", self.dir / "kw.txt"):
                self.assertIn("cdr", (await fire(app, "/addkw CDR"))[0])
                await fire(app, "/delkw leak")
                self.assertEqual(app.kw, ["lookup", "aadhaar", "cdr"])
                self.assertEqual(config.load_keywords(), ["lookup", "aadhaar", "cdr"])

        run(go())

    def test_tappable_bot_keyboard_and_loaded_keywords(self):
        kws = config.load_keywords()
        self.assertGreaterEqual(len(kws), 25)
        self.assertIn("stealer", kws)
        self.assertIn("aadhaar", kws)

        async def go():
            self.seed(Channel(12, "leakch2", "Leak 2", members=5000), [Msg(1, "aadhaar leak")])
            app = self.make_bot()
            ev_menu = Ev("/menu")
            for cb, b in app.bot.handlers:
                if getattr(b, "kind", None) == "msg":
                    m = re.match(b.pattern, "/menu")
                    if m and b.func(ev_menu):
                        ev_menu.pattern_match = m
                        await cb(ev_menu)
                        break
            self.assertIsNotNone(ev_menu.reply_buttons[0])
            self.assertEqual(ev_menu.reply_buttons[0][0][0].text, "🔍 Scan")

            # Tap keyboard buttons directly
            self.assertIn("leakch2", (await fire(app, "🏆 Top"))[0])
            self.assertIn("Entries:", (await fire(app, "📈 Stats"))[0])
            self.assertIn("BreachSentinel Health Diagnostics", (await fire(app, "🩺 Health"))[0])
            self.assertIn("BreachSentinel Control Bot", (await fire(app, "❓ Help"))[0])
            self.assertIn("Keyboard hidden", (await fire(app, "/hide"))[0])

            # Test max_search_keywords cap in scan vs all in deepscan
            self.cfg.max_search_keywords = 2
            fc = FakeClient(self.w)
            await Scanner(fc, self.db, self.cfg, ["k1", "k2", "k3"]).run_job("scan")
            self.assertEqual(len(fc.search_calls), 2)

        run(go())


class BannerLockAndCliTests(Base):
    def test_terminal_banner_and_cli(self):
        art = banner.render_banner(colored=False)
        self.assertIn("BreachSentinel v2.0.0", art)
        out = io.StringIO()
        env = {"DATA_DIR": str(self.dir / "cli"), "CLI_BANNER": "1"}
        with mock.patch.dict(os.environ, env), mock.patch.object(main_mod, "setup_logging", lambda d: None), \
                contextlib.redirect_stdout(out):
            code = main_mod.main(["stats"])
        self.assertEqual(code, 0)
        self.assertIn("BreachSentinel", out.getvalue())
        self.assertIn("Entries: 0", out.getvalue())

    @unittest.skipIf(os.name == "nt", "POSIX PID check")
    def test_session_lock(self):
        p = self.dir / "run.lock"
        p.write_text(str(os.getppid()))
        with self.assertRaises(SystemExit):
            util.SessionLock(p).__enter__()
        p.write_text("99999999")
        with util.SessionLock(p):
            self.assertEqual(p.read_text(), str(os.getpid()))
        self.assertFalse(p.exists())


if __name__ == "__main__":
    unittest.main()
