#!/usr/bin/env python3
"""BreachSentinel - metadata-only Telegram breach/leak intelligence, live monitoring & takedown suite."""
import argparse
import asyncio
import sys
import time
from pathlib import Path

from sentinel import config, reports
from sentinel.banner import CliProgressDisplay, print_banner
from sentinel.db import DB
from sentinel.util import SessionLock, fmt_duration, setup_logging

OFFLINE = {
    "check",
    "stats",
    "top",
    "invites",
    "search",
    "detail",
    "graph",
    "changes",
    "history",
    "cooldowns",
    "clearcooldowns",
    "errors",
    "backup",
    "report",
    "bulkreport",
    "note",
    "watch",
    "unwatch",
    "watchlist",
    "ignore",
    "unignore",
    "ignored",
    "export",
    "keywords",
}


def build_parser():
    p = argparse.ArgumentParser(prog="main.py", description=__doc__)
    p.add_argument("--no-banner", action="store_true", help="suppress the terminal ASCII logo")
    s = p.add_subparsers(dest="cmd", required=True, metavar="command")

    s.add_parser("check", help="verify settings, login session and database")
    s.add_parser("login", help="one-time Telegram login of the dedicated search account")
    s.add_parser("scan", help="full 7-phase discovery & takedown scan")
    s.add_parser("deepscan", help="extended scan (+ global public post search)")
    s.add_parser("recheck", help="verify which entries were removed / restricted / expired")
    s.add_parser("watchscan", help="fast scan of priority watchlist targets only")
    s.add_parser("bot", help="run owner-only Telegram control bot (+ live progress bar & auto scan)")

    s.add_parser("stats", help="database and risk-tier summary")
    t = s.add_parser("top", help="entries ranked by 0-100 risk score")
    t.add_argument("n", nargs="?", type=int, default=15)
    t.add_argument("--min-score", type=int, default=0)

    i = s.add_parser("invites", help="private invite links found (title/members only)")
    i.add_argument("n", nargs="?", type=int, default=15)

    sr = s.add_parser("search", help="search local database")
    sr.add_argument("query", nargs="+")

    dt = s.add_parser("detail", help="detailed intelligence dossier for an entity")
    dt.add_argument("name")

    gr = s.add_parser("graph", help="connected network graph for an entity")
    gr.add_argument("name")

    s.add_parser("changes", help="recent status changes (takedown proof)")
    s.add_parser("history", help="recent scan run history & stop reasons")
    s.add_parser("cooldowns", help="show active Telegram rate-limit cooldowns")
    s.add_parser("clearcooldowns", help="clear saved Telegram rate-limit cooldowns")
    s.add_parser("errors", help="list entities with scan errors")
    s.add_parser("backup", help="create a consistent SQLite database backup")

    r = s.add_parser("report", help="evidence block for a takedown report")
    r.add_argument("name", help="username, or +INVITEHASH")
    r.add_argument("--template", choices=["standard", "telegram", "certin"], default="standard")

    br = s.add_parser("bulkreport", help="write consolidated takedown dossier file")
    br.add_argument("n", nargs="?", type=int, default=10)
    br.add_argument("--template", choices=["standard", "telegram", "certin"], default="standard")

    n = s.add_parser("note", help="add a note, e.g. 'reported to Telegram'")
    n.add_argument("name")
    n.add_argument("text", nargs="+")

    w = s.add_parser("watch", help="add entity to priority watchlist")
    w.add_argument("name")
    uw = s.add_parser("unwatch", help="remove entity from watchlist")
    uw.add_argument("name")
    s.add_parser("watchlist", help="show priority watchlist")

    ig = s.add_parser("ignore", help="mark false positive to suppress from rankings/alerts")
    ig.add_argument("name")
    uig = s.add_parser("unignore", help="restore ignored entity")
    uig.add_argument("name")
    s.add_parser("ignored", help="list ignored entities")

    ex = s.add_parser("export", help="write CSV / JSON / HTML reports to data/exports/")
    ex.add_argument("--format", choices=["csv", "json", "html", "all"], default="all")

    s.add_parser("keywords", help="list active search keywords")
    return p


def need_telethon():
    try:
        import telethon  # noqa: F401
    except ImportError:
        raise SystemExit("telethon is not installed. Run:  pip install -r requirements.txt")


def user_client(cfg):
    from telethon import TelegramClient

    return TelegramClient(cfg.user_session, cfg.api_id, cfg.api_hash, flood_sleep_threshold=0)


async def do_login(cfg):
    async with user_client(cfg) as client:
        me = await client.get_me()
        print(f"Logged in as {me.first_name} (id {me.id}). Session saved in {cfg.data_dir}/")


async def do_job(cfg, db, kws, what):
    from sentinel.scanner import Scanner

    display = CliProgressDisplay()
    async with user_client(cfg) as client:
        sc = Scanner(client, db, cfg, kws)
        res = await sc.run_job(
            what,
            trigger="cli",
            on_progress=lambda snap, force=False: display.update(snap),
        )
        display.finish(res.snapshot)
        print(res.summary)
        return 0 if res.stop_info.status in ("completed", "partial_flood", "paused_flood", "stopped_user") else 1


def print_check(cfg, db, kws):
    session = Path(cfg.user_session + ".session")
    have_api = bool(cfg.api_id and cfg.api_hash)
    rows = [
        ("API id / hash", "ok" if have_api else "MISSING -> fill .env"),
        ("Search account session", "found" if session.exists() else "missing -> python3 main.py login"),
        ("BOT_TOKEN", "set" if cfg.bot_token else "not set (only needed for `bot`)"),
        ("OWNER_ID", cfg.owner_id or "not set (run `bot`, send /myid to your bot)"),
        ("Auto scan", f"every {cfg.auto_scan_hours:g}h" if cfg.auto_scan_hours > 0 else "off"),
        ("Global search", "enabled" if cfg.enable_global_search else "deepscan-only"),
        ("Recommendations", "enabled" if cfg.enable_recommendations else "off"),
        ("Data folder", cfg.data_dir),
    ]
    for k, v in rows:
        print(f"{k:24} {v}")
    print(reports.stats_text(db, kws))
    return session.exists() and have_api


async def check_session(cfg):
    client = user_client(cfg)
    await client.connect()
    try:
        ok = await client.is_user_authorized()
    finally:
        await client.disconnect()
    print(f"{'Session authorized':24} " + ("yes" if ok else "NO -> python3 main.py login"))


def main(argv=None):
    args = build_parser().parse_args(argv)
    cmd = args.cmd
    cfg = config.load(require_api=cmd not in OFFLINE)
    print_banner(enabled=cfg.cli_banner and not args.no_banner)
    setup_logging(cfg.data_dir)
    db, kws = DB(cfg.db_path), config.load_keywords()
    try:
        if cmd == "stats":
            print(reports.stats_text(db, kws))
        elif cmd == "top":
            print(reports.top_text(db, kws, args.n, min_score=args.min_score))
        elif cmd == "invites":
            print(reports.invites_text(db, kws, args.n))
        elif cmd == "search":
            print(reports.search_text(db, kws, " ".join(args.query)))
        elif cmd == "detail":
            print(reports.detail_text(db, args.name, kws) or "not in DB")
        elif cmd == "graph":
            print(reports.graph_text(db, args.name) or "not in DB")
        elif cmd == "changes":
            print(reports.changes_text(db))
        elif cmd == "history":
            print(reports.history_text(db))
        elif cmd == "cooldowns":
            cds = db.active_cooldowns()
            if not cds:
                print("No active rate-limit cooldowns.")
            else:
                for c in cds:
                    print(f"{c['bucket']}: {fmt_duration(c['seconds'])} left ({c['reason'] or '-'})")
        elif cmd == "clearcooldowns":
            print(f"Cleared {db.clear_cooldowns()} cooldown(s).")
        elif cmd == "errors":
            print(reports.errors_text(db))
        elif cmd == "backup":
            cfg.export_dir.mkdir(parents=True, exist_ok=True)
            stamp = time.strftime("%Y%m%d_%H%M%S", time.gmtime())
            print("wrote", db.backup_to(cfg.export_dir / f"sentinel_backup_{stamp}.db"))
        elif cmd == "report":
            print(reports.report(db, args.name, kws, template=args.template) or "not in DB")
        elif cmd == "bulkreport":
            print("wrote", reports.write_bulk_dossier(db, kws, cfg.export_dir, top_n=args.n, template=args.template))
        elif cmd == "note":
            print("noted" if reports.add_note(db, args.name, " ".join(args.text)) else "not in DB")
        elif cmd == "watch":
            print("added to watchlist" if db.set_flag(args.name, "watched", True) else "not in DB")
        elif cmd == "unwatch":
            print("removed from watchlist" if db.set_flag(args.name, "watched", False) else "not in DB")
        elif cmd == "watchlist":
            print(reports.watchlist_text(db, kws))
        elif cmd == "ignore":
            print("ignored" if db.set_flag(args.name, "ignored", True) else "not in DB")
        elif cmd == "unignore":
            print("unignored" if db.set_flag(args.name, "ignored", False) else "not in DB")
        elif cmd == "ignored":
            print(reports.ignored_text(db))
        elif cmd == "export":
            for p in reports.export_all(db, kws, cfg.export_dir, fmt=args.format):
                print("wrote", p)
        elif cmd == "keywords":
            print("Keywords:", ", ".join(kws))
        elif cmd == "check":
            if print_check(cfg, db, kws):
                need_telethon()
                with SessionLock(cfg.lock_path):
                    asyncio.run(check_session(cfg))
        elif cmd == "login":
            need_telethon()
            with SessionLock(cfg.lock_path):
                asyncio.run(do_login(cfg))
        elif cmd in ("scan", "deepscan", "recheck", "watchscan"):
            need_telethon()
            with SessionLock(cfg.lock_path):
                return asyncio.run(do_job(cfg, db, kws, cmd))
        elif cmd == "bot":
            need_telethon()
            from sentinel.bot import run_bot

            with SessionLock(cfg.lock_path):
                asyncio.run(run_bot(cfg, db, kws))
    except KeyboardInterrupt:
        print("\nStopped by user (Ctrl+C). Database checkpoint saved.")
        return 130
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
