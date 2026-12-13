"""Intelligence reports, takedown dossier templates (Telegram / CERT-In / standard),
network graph summaries, search, run history, and CSV / JSON / HTML exports (no Telegram access needed).
"""
import csv
import html
import json
import re
from pathlib import Path

from .db import DATA_EXT, ts
from .scoring import invite_score, score, score_details, severity_label
from .util import fmt_duration, human_size

_INVITE_KEY = re.compile(r"(?:t(?:elegram)?\.me/|tg://join\?invite=)?(?:\+|joinchat/)?([A-Za-z0-9_-]{16,})")
_INVITE_PREFIX = re.compile(r"(?:t(?:elegram)?\.me/|tg://join\?invite=)?(?:\+|joinchat/)([A-Za-z0-9_-]{16,})")


def invite_hash(key):
    """'+HASH', 't.me/+HASH' or 'joinchat/HASH' -> HASH; a plain username -> None."""
    m = _INVITE_PREFIX.search(key.strip())
    return m.group(1) if m else None


def _is_data_file(name):
    return bool(name) and name.lower().endswith(DATA_EXT)


def _members(n):
    return f"{n:,}" if n else "?"


# ---- rankings ---------------------------------------------------------------
def ranked(db, kws, unnotified=False, include_gone=False, min_score=0, include_ignored=False):
    out = []
    for r in db.ranked_entities(unnotified=unnotified, include_gone=include_gone, include_ignored=include_ignored):
        s = score(r, kws)
        if s >= min_score:
            out.append((s, r))
    out.sort(key=lambda t: (-t[0], -(t[1]["members"] or 0), t[1]["username"].lower()))
    return out


def ranked_invites(db, kws, unnotified=False):
    out = [(invite_score(r, kws), r) for r in db.ranked_invites(unnotified)]
    out.sort(key=lambda t: (-t[0], -(t[1]["members"] or 0)))
    return out


def entity_line(s, r):
    sev = severity_label(s)
    watch = " [WATCH]" if ("watched" in r.keys() and r["watched"]) else ""
    return (
        f"[{sev} {s:2d}] {r['kind']} @{r['username']}{watch} | "
        f"{_members(r['members'])} members | {r['ev']} posts | {r['status']}"
    )


def invite_line(s, r):
    sev = severity_label(s)
    return (
        f"[{sev} {s:2d}] https://t.me/+{r['hash']} | {r['title'] or '?'} | "
        f"{_members(r['members'])} members"
    )


def top_text(db, kws, n=15, min_score=0):
    rows = ranked(db, kws, min_score=min_score)[: max(1, min(n, 40))]
    if not rows:
        return "Nothing matching yet - run /scan first."
    return "\n".join(f"{i}. {entity_line(s, r)}" for i, (s, r) in enumerate(rows, 1))


def invites_text(db, kws, n=15):
    rows = ranked_invites(db, kws)[: max(1, min(n, 40))]
    if not rows:
        return "No valid private invite links stored yet."
    return "\n".join(f"{i}. {invite_line(s, r)}" for i, (s, r) in enumerate(rows, 1))


def stats_text(db, kws=()):
    fmt = lambda d: ", ".join(f"{k} {v}" for k, v in sorted(d.items())) or "none"
    c = db.counts()
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for s, _ in ranked(db, kws):
        sev_counts[severity_label(s)] += 1
    watched = db.one("SELECT COUNT(*) FROM entities WHERE watched=1") or 0
    ignored = db.one("SELECT COUNT(*) FROM entities WHERE ignored=1") or 0
    pending_links = db.one("SELECT COUNT(*) FROM links WHERE resolved=0") or 0
    last_run = db.all("SELECT * FROM scan_runs ORDER BY id DESC LIMIT 1")
    last_txt = "never"
    if last_run:
        lr = last_run[0]
        last_txt = f"#{lr['id']} {lr['job_type']} -> {lr['status']} ({lr['progress_pct']}%, {lr['stop_code'] or '-'})"
    return (
        f"Entries: {c['entities']} ({fmt(db.breakdown('entities', 'status'))}) | "
        f"types: {fmt(db.breakdown('entities', 'kind'))}\n"
        f"Risk tiers (active): CRIT {sev_counts['CRITICAL']} | HIGH {sev_counts['HIGH']} | "
        f"MED {sev_counts['MEDIUM']} | LOW {sev_counts['LOW']}\n"
        f"Evidence posts: {c['evidence']} | Graph edges: {c['entity_edges']}\n"
        f"Private invites: {c['invites']} ({fmt(db.breakdown('invites', 'state'))})\n"
        f"Watchlist: {watched} | Ignored: {ignored} | Pending handles: {pending_links}\n"
        f"Last run: {last_txt}"
    )


def search_text(db, kws, query):
    if not query or not query.strip():
        return "Usage: search QUERY"
    ents, invs = db.search_db(query)
    if not ents and not invs:
        return f"No matches found for '{query}'."
    lines = [f"Search results for '{query}':"]
    if ents:
        lines.append("\nEntities:")
        for i, r in enumerate(ents[:20], 1):
            s = score(r, kws)
            lines.append(f" {i}. {entity_line(s, r)}")
    if invs:
        lines.append("\nPrivate invites:")
        for i, r in enumerate(invs[:10], 1):
            s = invite_score(r, kws)
            lines.append(f" {i}. {invite_line(s, r)} ({r['state']})")
    return "\n".join(lines)


def detail_text(db, name, kws):
    row = db.find_entity(name)
    if not row:
        return None
    ev = db.evidence_for(row["tg_id"])
    files = sum(1 for e in ev if _is_data_file(e["filename"]))
    max_sz = max((e["filesize"] or 0 for e in ev), default=0)
    out_edges, in_edges = db.edges_for(row["tg_id"], row["username"])
    det = score_details(
        row, kws, ev=len(ev), files=files, max_filesize=max_sz, edge_count=len(out_edges) + len(in_edges)
    )
    breakdown = ", ".join(f"{lbl}: +{pts}" for lbl, pts in det["breakdown"]) or "none"
    hist = db.all(
        "SELECT * FROM status_history WHERE target_key=? COLLATE NOCASE ORDER BY id DESC LIMIT 5",
        f"@{row['username']}",
    )
    lines = [
        f"INTELLIGENCE DOSSIER: @{row['username']} ({row['kind'].upper()})",
        f"Risk Score: {det['score']}/100 [{det['severity']}]",
        f"Breakdown: {breakdown}",
        f"Telegram ID: {row['tg_id']} | Link: https://t.me/{row['username']}",
        f"Title: {row['title'] or '-'}",
        f"Members: {_members(row['members'])} | Status: {row['status']}",
        f"Flags: watched={'yes' if row['watched'] else 'no'} | ignored={'yes' if row['ignored'] else 'no'}",
        f"Found via: {row['found_via'] or '-'} | First seen: {row['first_seen']}",
        f"Last scanned: {row['last_scanned'] or '-'} | Last checked: {row['last_checked'] or '-'}",
        f"External domains: {row['ext_domains'] or '-'}",
        f"Payment indicators: {row['payment_flags'] or '-'}",
        f"Last scan error: {row['last_error'] or 'none'} (fails: {row['fail_count']})",
        f"Description: {row['about'] or '-'}",
        f"Notes: {row['notes'] or '-'}",
        f"Network: {len(out_edges)} outbound | {len(in_edges)} inbound connections",
        f"Recent Evidence ({len(ev)} total):",
    ]
    for i, e in enumerate(ev[:10], 1):
        fname = f"{e['filename']} ({human_size(e['filesize'])})" if e["filename"] else "-"
        lines.append(f" {i}. {e['link']} | '{e['matched']}' | {fname} | {(e['msg_date'] or '')[:10]}")
    if hist:
        lines.append("Status Timeline:")
        for h in hist:
            lines.append(
                f" - {h['changed_at']}: {h['old_status']} -> {h['new_status']}"
                + (f" ({h['reason']})" if h["reason"] else "")
            )
    return "\n".join(lines)


def graph_text(db, name):
    row = db.find_entity(name)
    if not row:
        return None
    out_edges, in_edges = db.edges_for(row["tg_id"], row["username"])
    lines = [f"NETWORK GRAPH for @{row['username']} (ID {row['tg_id']})"]
    lines.append(f"\nOutbound connections ({len(out_edges)}):")
    if not out_edges:
        lines.append(" (none recorded)")
    for e in out_edges[:25]:
        target = e["dst_username"] and f"@{e['dst_username']} [{e['dst_status']}]" or e["dst_key"]
        lines.append(f" -> [{e['edge_type']}] {target} (x{e['weight']})")
    lines.append(f"\nInbound references ({len(in_edges)}):")
    if not in_edges:
        lines.append(" (none recorded)")
    for e in in_edges[:25]:
        lines.append(f" <- [{e['edge_type']}] @{e['src_username']} [{e['src_status']}] (x{e['weight']})")
    return "\n".join(lines)


def history_text(db, limit=10):
    runs = db.recent_runs(limit)
    if not runs:
        return "No scan runs recorded yet."
    lines = ["Recent Scan Runs:"]
    for r in runs:
        dur = fmt_duration(r["elapsed_sec"])
        line = (
            f"#{r['id']} [{r['trigger']}] {r['job_type']} | {r['status']} ({r['progress_pct']}%) | "
            f"{dur} | {r['started_at']}"
        )
        lines.append(line)
        if r["stop_code"] and r["stop_code"] != "OK":
            lines.append(f"   Reason: {r['stop_code']} - {r['stop_reason']}")
            if r["stop_remedy"]:
                lines.append(f"   Fix: {r['stop_remedy']}")
    return "\n".join(lines)


def changes_text(db, limit=20):
    rows = db.recent_changes(limit)
    if not rows:
        return "No status changes (gone/restricted/dead) recorded yet."
    lines = ["Recent Status Changes (Takedown & Resurrection Log):"]
    for r in rows:
        lines.append(
            f"- {r['changed_at']} | {r['target_type']} {r['target_key']}: "
            f"{r['old_status']} -> {r['new_status']}" + (f" ({r['reason']})" if r["reason"] else "")
        )
    return "\n".join(lines)


def watchlist_text(db, kws):
    rows = db.watchlist()
    if not rows:
        return "Watchlist is empty. Use /watch NAME to prioritize high-value targets."
    lines = ["Priority Watchlist:"]
    for i, r in enumerate(rows, 1):
        lines.append(f"{i}. {entity_line(score(r, kws), r)}")
    return "\n".join(lines)


def ignored_text(db):
    rows = db.ignored_list()
    if not rows:
        return "Ignore list is empty. Use /ignore NAME to suppress false positives."
    return "Ignored (False-Positive Suppression):\n" + "\n".join(
        f"- @{r['username']} ({r['kind']}, {r['title'] or '-'})" for r in rows
    )


def errors_text(db, limit=25):
    rows = db.error_entities(limit)
    if not rows:
        return "No scan errors recorded on any entity."
    lines = ["Entities with Scan Errors:"]
    for r in rows:
        lines.append(f"- {r['kind']} @{r['username']} | fails={r['fail_count']} | {r['last_error']}")
    return "\n".join(lines)


# ---- takedown report blocks ---------------------------------------------------
def _evidence_lines(ev, limit=30):
    lines = []
    for i, e in enumerate(ev[:limit], 1):
        fname = f"{e['filename']} ({human_size(e['filesize'])})" if e["filename"] else "-"
        lines.append(f" {i}. {e['link']} | matched '{e['matched']}' | {fname} | {(e['msg_date'] or '')[:10]}")
    if len(ev) > limit:
        lines.append(f" ... +{len(ev) - limit} more (see export)")
    return lines


def entity_report(db, name, kws, template="standard"):
    row = db.find_entity(name)
    if not row:
        return None
    ev = db.evidence_for(row["tg_id"])
    files = sum(1 for e in ev if _is_data_file(e["filename"]))
    max_sz = max((e["filesize"] or 0 for e in ev), default=0)
    out_edges, in_edges = db.edges_for(row["tg_id"], row["username"])
    det = score_details(
        row, kws, ev=len(ev), files=files, max_filesize=max_sz, edge_count=len(out_edges) + len(in_edges)
    )
    tpl = (template or "standard").lower().strip()

    if tpl == "telegram":
        lines = [
            "Subject: Abuse / Data-Leak Takedown Request - Telegram Public Entity",
            "To: abuse@telegram.org",
            "",
            "Hello Telegram Trust & Safety Team,",
            "",
            "Please review the following public Telegram entity suspected of distributing leaked/stolen personal data:",
            f"- Type: {row['kind']}",
            f"- Username / Link: @{row['username']} (https://t.me/{row['username']})",
            f"- Numeric Telegram ID: {row['tg_id']}",
            f"- Title: {row['title'] or '-'}",
            f"- Public Description: {row['about'] or '-'}",
            f"- Observed UTC Timestamp: {row['first_seen']} to {row['last_seen']}",
            "",
            f"Sample Public Evidence URLs ({min(len(ev), 15)} of {len(ev)}):",
        ]
        lines.extend(_evidence_lines(ev, limit=15))
        lines.extend(["", "Thank you for investigating and taking appropriate action under Telegram Terms of Service."])
        return "\n".join(lines)

    if tpl in ("certin", "legal", "i4c"):
        lines = [
            "INCIDENT EVIDENCE PACKET (CERT-In / I4C / Lawful Takedown Review)",
            f"Generated (UTC): {ts()}",
            f"Target Entity: https://t.me/{row['username']} (Numeric ID: {row['tg_id']}, Kind: {row['kind']})",
            f"Title: {row['title'] or '-'} | Members: {_members(row['members'])}",
            f"Current Status: {row['status']}" + (f" (changed {row['status_changed']})" if row["status_changed"] else ""),
            f"Triage Risk Score: {det['score']}/100 [{det['severity']}] (ranking aid - human verification required)",
            f"Profile Bio: {row['about'] or '-'}",
            f"Linked External Domains: {row['ext_domains'] or 'none'} | Payment Signals: {row['payment_flags'] or 'none'}",
            f"Connected Nodes: {len(out_edges)} outbound, {len(in_edges)} inbound",
            f"Analyst Notes: {row['notes'] or '-'}",
            "",
            f"Public Post Evidence ({len(ev)} entries):",
        ]
        lines.extend(_evidence_lines(ev, limit=30))
        return "\n".join(lines)

    lines = [
        f"{row['kind'].upper()} REPORT",
        f"Link: https://t.me/{row['username']}",
        f"ID: {row['tg_id']}",
        f"Title: {row['title'] or '-'}",
        f"Members: {_members(row['members'])}",
        f"Description: {row['about'] or '-'}",
        f"First seen (UTC): {row['first_seen']}",
        f"Status: {row['status']}" + (f" (since {row['status_changed']})" if row["status_changed"] else ""),
        f"Found via: {row['found_via'] or '-'}",
        f"Triage score: {det['score']}/100 [{det['severity']}] (a ranking aid, not proof)",
        f"Attribution clues: domains={row['ext_domains'] or '-'} | payments={row['payment_flags'] or '-'}",
        f"Notes: {row['notes'] or '-'}",
        f"Evidence posts ({len(ev)}):",
    ]
    lines.extend(_evidence_lines(ev, limit=30))
    return "\n".join(lines)


def invite_report(db, h, kws):
    row = db.find_invite(h)
    if not row:
        return None
    sc = invite_score(row, kws)
    return "\n".join([
        f"PRIVATE {(row['kind'] or 'group').upper()} (invite link) REPORT",
        f"Invite: https://t.me/+{row['hash']}",
        f"State: {row['state']}",
        f"Title: {row['title'] or '-'}",
        f"Members: {_members(row['members'])}",
        f"Description: {row['about'] or '-'}",
        f"Posted publicly at: {row['src_link'] or '-'}",
        f"First seen (UTC): {row['first_seen']}",
        f"Last checked (UTC): {row['last_checked'] or '-'}",
        f"Triage score: {sc}/100 [{severity_label(sc)}] (a ranking aid, not proof)",
        f"Notes: {row['notes'] or '-'}",
    ])


def report(db, key, kws, template="standard"):
    h = invite_hash(key)
    return invite_report(db, h, kws) if h else entity_report(db, key, kws, template=template)


def add_note(db, key, text):
    h = invite_hash(key)
    return db.add_invite_note(h, text) if h else db.add_note(key, text)


def write_bulk_dossier(db, kws, out_dir, top_n=10, template="standard"):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = ranked(db, kws)[: max(1, min(top_n, 50))]
    stamp = ts().replace("-", "").replace(":", "")[:13]
    path = out_dir / f"bulk_takedown_{stamp}.txt"
    blocks = [
        f"BREACHSENTINEL BULK TAKEDOWN DOSSIER ({ts()})\nTargets included: {len(rows)}\n"
        + "=" * 72
    ]
    for s, r in rows:
        blk = entity_report(db, r["username"], kws, template=template)
        if blk:
            blocks.append(blk)
    path.write_text("\n\n" + ("\n" + "=" * 72 + "\n\n").join(blocks[1:]) + "\n", encoding="utf-8")
    if not rows:
        path.write_text("No active entities to export.\n", encoding="utf-8")
    return path


# ---- CSV / JSON / HTML exports -----------------------------------------------
def _safe(v):
    """Neutralise spreadsheet formulas: titles and descriptions come from untrusted channels."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


def export_csv(db, kws, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = ts().replace("-", "").replace(":", "")[:13]
    paths = []

    def write(name, header, rows):
        p = out_dir / f"{name}_{stamp}.csv"
        with p.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows([[_safe(c) for c in r] for r in rows])
        paths.append(p)

    write(
        "entities",
        [
            "username",
            "type",
            "tg_id",
            "title",
            "members",
            "status",
            "status_changed",
            "first_seen",
            "last_seen",
            "found_via",
            "score",
            "severity",
            "evidence_posts",
            "data_files",
            "watched",
            "ignored",
            "ext_domains",
            "payment_flags",
            "notes",
            "about",
        ],
        [
            [
                r["username"],
                r["kind"],
                r["tg_id"],
                r["title"],
                r["members"],
                r["status"],
                r["status_changed"],
                r["first_seen"],
                r["last_seen"],
                r["found_via"],
                s,
                severity_label(s),
                r["ev"],
                r["files"],
                r["watched"],
                r["ignored"],
                r["ext_domains"],
                r["payment_flags"],
                r["notes"],
                r["about"],
            ]
            for s, r in ranked(db, kws, include_gone=True, include_ignored=True)
        ],
    )
    write(
        "evidence",
        ["username", "link", "matched", "filename", "filesize", "msg_date", "seen_at", "source_kind"],
        [
            [
                e["username"],
                e["link"],
                e["matched"],
                e["filename"],
                e["filesize"],
                e["msg_date"],
                e["seen_at"],
                e["source_kind"],
            ]
            for e in db.all(
                "SELECT v.*, e.username FROM evidence v JOIN entities e ON e.tg_id=v.tg_id "
                "ORDER BY e.username, v.msg_date"
            )
        ],
    )
    write(
        "invites",
        [
            "invite_link",
            "state",
            "kind",
            "title",
            "members",
            "about",
            "posted_at",
            "first_seen",
            "last_checked",
            "score",
            "notes",
        ],
        [
            [
                f"https://t.me/+{r['hash']}",
                r["state"],
                r["kind"],
                r["title"],
                r["members"],
                r["about"],
                r["src_link"],
                r["first_seen"],
                r["last_checked"],
                invite_score(r, kws),
                r["notes"],
            ]
            for r in db.all("SELECT * FROM invites ORDER BY state, title")
        ],
    )
    write(
        "edges",
        ["src_id", "dst_key", "dst_id", "edge_type", "weight", "first_seen", "last_seen"],
        [
            [r["src_id"], r["dst_key"], r["dst_id"], r["edge_type"], r["weight"], r["first_seen"], r["last_seen"]]
            for r in db.all("SELECT * FROM entity_edges ORDER BY weight DESC")
        ],
    )
    write(
        "runs",
        ["id", "job_type", "trigger", "started_at", "ended_at", "status", "stop_code", "stop_reason", "progress_pct"],
        [
            [
                r["id"],
                r["job_type"],
                r["trigger"],
                r["started_at"],
                r["ended_at"],
                r["status"],
                r["stop_code"],
                r["stop_reason"],
                r["progress_pct"],
            ]
            for r in db.all("SELECT * FROM scan_runs ORDER BY id DESC")
        ],
    )
    return paths


def export_json(db, kws, out_dir):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = ts().replace("-", "").replace(":", "")[:13]
    p = out_dir / f"breachsentinel_{stamp}.json"
    payload = {
        "generated_at": ts(),
        "counts": db.counts(),
        "entities": [
            {
                **{k: r[k] for k in r.keys()},
                "risk_score": s,
                "severity": severity_label(s),
            }
            for s, r in ranked(db, kws, include_gone=True, include_ignored=True)
        ],
        "invites": [
            {**{k: r[k] for k in r.keys()}, "risk_score": invite_score(r, kws)}
            for r in db.all("SELECT * FROM invites ORDER BY state, title")
        ],
        "edges": [{k: r[k] for k in r.keys()} for r in db.all("SELECT * FROM entity_edges")],
        "recent_runs": [{k: r[k] for k in r.keys()} for r in db.recent_runs(20)],
    }
    p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return p


def export_html(db, kws, out_dir):
    """Generate a self-contained dark-mode intelligence report HTML (strictly escaped against XSS)."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = ts().replace("-", "").replace(":", "")[:13]
    p = out_dir / f"breachsentinel_report_{stamp}.html"
    rows = ranked(db, kws, include_gone=True)
    invs = ranked_invites(db, kws)
    c = db.counts()

    def esc(v):
        return html.escape("" if v is None else str(v), quote=True)

    ent_rows = []
    for s, r in rows[:200]:
        sev = severity_label(s)
        ent_rows.append(
            f"<tr data-sev='{esc(sev)}'>"
            f"<td><span class='badge {esc(sev.lower())}'>{esc(sev)} {s}</span></td>"
            f"<td>@{esc(r['username'])}<br><small>{esc(r['kind'])} | ID {esc(r['tg_id'])}</small></td>"
            f"<td>{esc(r['title'] or '-')}</td>"
            f"<td>{esc(_members(r['members']))}</td>"
            f"<td>{esc(r['ev'])} ({esc(r['files'])} files)</td>"
            f"<td>{esc(r['status'])}</td>"
            f"<td>{esc(r['ext_domains'] or '-')}</td>"
            f"<td>{esc(r['notes'] or '-')}</td>"
            "</tr>"
        )

    inv_rows = []
    for s, r in invs[:100]:
        sev = severity_label(s)
        inv_rows.append(
            f"<tr>"
            f"<td><span class='badge {esc(sev.lower())}'>{esc(sev)} {s}</span></td>"
            f"<td>+{esc(r['hash'])}</td>"
            f"<td>{esc(r['title'] or '-')}</td>"
            f"<td>{esc(_members(r['members']))}</td>"
            f"<td>{esc(r['state'])}</td>"
            f"<td>{esc(r['src_link'] or '-')}</td>"
            "</tr>"
        )

    doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BreachSentinel Intelligence Report</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#0b1020;color:#e2e8f0;margin:0;padding:24px;}}
h1,h2{{margin:0 0 12px;color:#38bdf8;}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0 24px;}}
.card{{background:#131b33;border:1px solid #243258;border-radius:10px;padding:14px;}}
.card b{{display:block;font-size:24px;color:#f8fafc;margin-top:4px;}}
input{{background:#131b33;color:#f8fafc;border:1px solid #334155;border-radius:8px;padding:10px 12px;width:100%;max-width:420px;margin-bottom:14px;}}
table{{width:100%;border-collapse:collapse;background:#11182d;border-radius:10px;overflow:hidden;margin-bottom:28px;font-size:14px;}}
th,td{{padding:10px 12px;border-bottom:1px solid #1e293b;text-align:left;vertical-align:top;}}
th{{background:#182342;color:#93c5fd;}}
.badge{{display:inline-block;padding:3px 8px;border-radius:999px;font-size:12px;font-weight:700;}}
.critical{{background:#7f1d1d;color:#fecaca;}}
.high{{background:#7c2d12;color:#fed7aa;}}
.medium{{background:#713f12;color:#fef08a;}}
.low{{background:#1e3a8a;color:#bfdbfe;}}
.info{{background:#334155;color:#cbd5e1;}}
</style>
</head>
<body>
<h1>BreachSentinel Intelligence Report</h1>
<p>Generated UTC: {esc(ts())} | Metadata-Only Takedown Triage</p>
<div class="grid">
  <div class="card">Entities<b>{c['entities']}</b></div>
  <div class="card">Evidence Posts<b>{c['evidence']}</b></div>
  <div class="card">Private Invites<b>{c['invites']}</b></div>
  <div class="card">Network Edges<b>{c['entity_edges']}</b></div>
  <div class="card">Scan Runs<b>{c['scan_runs']}</b></div>
</div>
<input id="q" placeholder="Filter entities by username, title, status, domain..." oninput="flt()">
<h2>Entities ({len(rows)})</h2>
<table id="etbl">
<thead><tr><th>Risk</th><th>Entity</th><th>Title</th><th>Members</th><th>Evidence</th><th>Status</th><th>Domains</th><th>Notes</th></tr></thead>
<tbody>{"".join(ent_rows) or "<tr><td colspan='8'>No entities</td></tr>"}</tbody>
</table>
<h2>Valid Private Invites ({len(invs)})</h2>
<table>
<thead><tr><th>Risk</th><th>Invite Hash</th><th>Title</th><th>Members</th><th>State</th><th>Source Post</th></tr></thead>
<tbody>{"".join(inv_rows) or "<tr><td colspan='6'>No invites</td></tr>"}</tbody>
</table>
<script>
function flt(){{
  var q=document.getElementById('q').value.toLowerCase();
  var trs=document.querySelectorAll('#etbl tbody tr');
  for(var i=0;i<trs.length;i++){{trs[i].style.display=trs[i].innerText.toLowerCase().indexOf(q)>=0?'':'none';}}
}}
</script>
</body>
</html>"""
    p.write_text(doc, encoding="utf-8")
    return p


def export_all(db, kws, out_dir, fmt="all"):
    fmt = (fmt or "all").lower().strip()
    paths = []
    if fmt in ("csv", "all"):
        paths.extend(export_csv(db, kws, out_dir))
    if fmt in ("json", "all"):
        paths.append(export_json(db, kws, out_dir))
    if fmt in ("html", "all"):
        paths.append(export_html(db, kws, out_dir))
    return paths
