"""SQLite persistence: entities, evidence, links, invites, network edges, status history, checkpoints & run history."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone

DATA_EXT = (
    ".csv",
    ".txt",
    ".sql",
    ".zip",
    ".rar",
    ".7z",
    ".json",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".xlsx",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".parquet",
    ".mdb",
    ".bak",
    ".dump",
    ".dmp",
    ".tsv",
)
_FILES = " OR ".join(f"lower(v.filename) LIKE '%{e}'" for e in DATA_EXT)

SCHEMA = """
CREATE TABLE IF NOT EXISTS entities(
    tg_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    username TEXT NOT NULL,
    title TEXT,
    about TEXT,
    members INTEGER,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'live',
    status_changed TEXT,
    found_via TEXT,
    last_scanned TEXT,
    last_checked TEXT,
    last_msg_id INTEGER NOT NULL DEFAULT 0,
    enriched INTEGER NOT NULL DEFAULT 0,
    notified INTEGER NOT NULL DEFAULT 0,
    last_notified_score INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    watched INTEGER NOT NULL DEFAULT 0,
    ignored INTEGER NOT NULL DEFAULT 0,
    fail_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    last_evidence_at TEXT,
    ext_domains TEXT,
    payment_flags TEXT,
    linked_chat_id INTEGER,
    last_rec_check TEXT
);
CREATE INDEX IF NOT EXISTS ix_entities_username ON entities(username COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS evidence(
    id INTEGER PRIMARY KEY,
    tg_id INTEGER NOT NULL,
    link TEXT NOT NULL UNIQUE,
    matched TEXT,
    filename TEXT,
    filesize INTEGER,
    msg_date TEXT,
    seen_at TEXT NOT NULL,
    source_kind TEXT NOT NULL DEFAULT 'post'
);
CREATE INDEX IF NOT EXISTS ix_evidence_tg ON evidence(tg_id);

CREATE TABLE IF NOT EXISTS links(
    handle TEXT PRIMARY KEY,
    src_id INTEGER,
    first_seen TEXT NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0,
    resolve_note TEXT,
    priority INTEGER NOT NULL DEFAULT 0,
    mention_count INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS invites(
    hash TEXT PRIMARY KEY,
    src_id INTEGER,
    src_link TEXT,
    first_seen TEXT NOT NULL,
    last_checked TEXT,
    state TEXT NOT NULL DEFAULT 'pending',
    title TEXT,
    about TEXT,
    members INTEGER,
    kind TEXT,
    notified INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    last_error TEXT
);

CREATE TABLE IF NOT EXISTS entity_edges(
    src_id INTEGER NOT NULL,
    dst_key TEXT NOT NULL,
    dst_id INTEGER,
    edge_type TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    weight INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (src_id, dst_key, edge_type)
);
CREATE INDEX IF NOT EXISTS ix_edges_dst ON entity_edges(dst_key);

CREATE TABLE IF NOT EXISTS status_history(
    id INTEGER PRIMARY KEY,
    target_type TEXT NOT NULL,
    target_key TEXT NOT NULL,
    old_status TEXT,
    new_status TEXT NOT NULL,
    reason TEXT,
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS keyword_state(
    keyword TEXT PRIMARY KEY,
    last_searched TEXT,
    hits INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rate_limits(
    bucket TEXT PRIMARY KEY,
    blocked_until TEXT NOT NULL,
    last_wait_sec INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_runs(
    id INTEGER PRIMARY KEY,
    job_type TEXT NOT NULL,
    trigger TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    status TEXT NOT NULL,
    stop_code TEXT,
    stop_reason TEXT,
    stop_remedy TEXT,
    last_phase TEXT,
    last_item TEXT,
    progress_pct INTEGER NOT NULL DEFAULT 0,
    elapsed_sec REAL NOT NULL DEFAULT 0,
    summary TEXT,
    stats_json TEXT
);
"""

_MIGRATIONS = {
    "entities": [
        ("last_notified_score", "INTEGER NOT NULL DEFAULT 0"),
        ("watched", "INTEGER NOT NULL DEFAULT 0"),
        ("ignored", "INTEGER NOT NULL DEFAULT 0"),
        ("fail_count", "INTEGER NOT NULL DEFAULT 0"),
        ("last_error", "TEXT"),
        ("last_evidence_at", "TEXT"),
        ("ext_domains", "TEXT"),
        ("payment_flags", "TEXT"),
        ("linked_chat_id", "INTEGER"),
        ("last_rec_check", "TEXT"),
    ],
    "evidence": [("source_kind", "TEXT NOT NULL DEFAULT 'post'")],
    "links": [
        ("resolve_note", "TEXT"),
        ("priority", "INTEGER NOT NULL DEFAULT 0"),
        ("mention_count", "INTEGER NOT NULL DEFAULT 1"),
    ],
    "invites": [("last_error", "TEXT")],
}


def ts(hours_ago=0.0):
    """UTC ISO timestamp (seconds); hours_ago may be negative for future cutoffs."""
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat(timespec="seconds")


class DB:
    def __init__(self, path):
        self.path = str(path)
        self.c = sqlite3.connect(self.path, timeout=15.0)
        self.c.row_factory = sqlite3.Row
        try:
            self.c.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error:
            pass
        self.c.executescript(SCHEMA)
        self._migrate()
        self.c.commit()

    def _migrate(self):
        for table, cols in _MIGRATIONS.items():
            existing = {r["name"] for r in self.c.execute(f"PRAGMA table_info({table})").fetchall()}
            for name, decl in cols:
                if name not in existing:
                    self.c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")

    def commit(self):
        self.c.commit()

    def close(self):
        self.c.close()

    def all(self, sql, *args):
        return self.c.execute(sql, args).fetchall()

    def one(self, sql, *args):
        row = self.c.execute(sql, args).fetchone()
        return row[0] if row else None

    # ---- entities ---------------------------------------------------------
    def upsert_entity(self, d, via):
        """Insert or refresh a public channel/group/bot. Returns True if newly inserted."""
        new = self.one("SELECT 1 FROM entities WHERE tg_id=?", d["tg_id"]) is None
        now = ts()
        self.c.execute(
            "INSERT INTO entities(tg_id,kind,username,title,members,first_seen,last_seen,found_via) "
            "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(tg_id) DO UPDATE SET username=excluded.username, "
            "title=COALESCE(excluded.title,title), members=COALESCE(excluded.members,members), "
            "last_seen=excluded.last_seen",
            (d["tg_id"], d["kind"], d["username"], d["title"], d["members"], now, now, via),
        )
        self.c.execute(
            "UPDATE entity_edges SET dst_id=? WHERE lower(dst_key)=lower(?) AND dst_id IS NULL",
            (d["tg_id"], d["username"]),
        )
        return new

    def find_entity(self, name):
        clean = name.lstrip("@").strip()
        if clean.isdigit():
            row = self.c.execute("SELECT * FROM entities WHERE tg_id=?", (int(clean),)).fetchone()
            if row:
                return row
        return self.c.execute(
            "SELECT * FROM entities WHERE username=? COLLATE NOCASE "
            "ORDER BY (status='live') DESC, last_seen DESC LIMIT 1",
            (clean,),
        ).fetchone()

    def to_scan(self, rescan_hours, limit, watch_only=False):
        """Watched targets first, then never-scanned, then oldest-scanned beyond rescan_hours."""
        extra = "AND watched=1 " if watch_only else ""
        return self.all(
            "SELECT tg_id, kind, username, last_msg_id, watched FROM entities "
            f"WHERE kind!='bot' AND status='live' AND ignored=0 {extra}"
            "AND (last_scanned IS NULL OR last_scanned < ?) "
            "ORDER BY watched DESC, last_scanned IS NOT NULL, last_scanned LIMIT ?",
            ts(rescan_hours),
            limit,
        )

    def mark_scanned(self, tg_id, newest_id):
        self.c.execute(
            "UPDATE entities SET last_scanned=?, last_msg_id=MAX(last_msg_id,?), "
            "fail_count=0, last_error=NULL WHERE tg_id=?",
            (ts(), newest_id, tg_id),
        )

    def record_entity_error(self, tg_id, err_text):
        self.c.execute(
            "UPDATE entities SET fail_count=fail_count+1, last_error=? WHERE tg_id=?",
            (err_text[:200], tg_id),
        )

    def append_indicators(self, tg_id, domains=(), payments=()):
        if not domains and not payments:
            return
        row = self.c.execute(
            "SELECT ext_domains, payment_flags FROM entities WHERE tg_id=?", (tg_id,)
        ).fetchone()
        if not row:
            return
        cur_dom = [x for x in (row["ext_domains"] or "").split(",") if x]
        for d in domains:
            if d and d not in cur_dom and len(cur_dom) < 12:
                cur_dom.append(d)
        cur_pay = [x for x in (row["payment_flags"] or "").split(",") if x]
        for p in payments:
            if p and p not in cur_pay:
                cur_pay.append(p)
        self.c.execute(
            "UPDATE entities SET ext_domains=?, payment_flags=? WHERE tg_id=?",
            (",".join(cur_dom) or None, ",".join(cur_pay) or None, tg_id),
        )

    def to_enrich(self, limit):
        return self.all(
            "SELECT tg_id, kind, username FROM entities "
            "WHERE enriched=0 AND status='live' AND ignored=0 "
            "ORDER BY watched DESC, first_seen DESC LIMIT ?",
            limit,
        )

    def set_enriched(self, tg_id, about, members, linked_chat_id=None):
        self.c.execute(
            "UPDATE entities SET about=COALESCE(?,about), members=COALESCE(?,members), "
            "linked_chat_id=COALESCE(?,linked_chat_id), enriched=1 WHERE tg_id=?",
            (about, members, linked_chat_id, tg_id),
        )

    def to_recommend(self, limit, recheck_hours=72.0):
        return self.all(
            "SELECT tg_id, username FROM entities "
            "WHERE kind='channel' AND status='live' AND ignored=0 "
            "AND (last_rec_check IS NULL OR last_rec_check < ?) "
            "ORDER BY watched DESC, members DESC NULLS LAST, last_rec_check IS NOT NULL LIMIT ?",
            ts(recheck_hours),
            limit,
        )

    def mark_rec_checked(self, tg_id):
        self.c.execute("UPDATE entities SET last_rec_check=? WHERE tg_id=?", (ts(), tg_id))

    def to_recheck(self, limit, watch_only=False):
        extra = "AND watched=1 " if watch_only else ""
        return self.all(
            "SELECT tg_id, kind, username, status FROM entities "
            f"WHERE status IN ('live','restricted') AND ignored=0 {extra}"
            "ORDER BY watched DESC, last_checked IS NOT NULL, last_checked LIMIT ?",
            limit,
        )

    def set_status(self, tg_id, status, why=""):
        now = ts()
        old = self.one("SELECT status FROM entities WHERE tg_id=?", tg_id)
        username = self.one("SELECT username FROM entities WHERE tg_id=?", tg_id) or str(tg_id)
        note = f"{now[:10]} became {status}" + (f" ({why})" if why else "")
        resurrected = old == "gone" and status == "live"
        self.c.execute(
            "UPDATE entities SET status=?, status_changed=?, last_checked=?, "
            "notified=CASE WHEN ? THEN 0 ELSE notified END, "
            "last_notified_score=CASE WHEN ? THEN 0 ELSE last_notified_score END, "
            "notes=COALESCE(notes||' | ','')||? WHERE tg_id=?",
            (status, now, now, resurrected, resurrected, note, tg_id),
        )
        self.c.execute(
            "INSERT INTO status_history(target_type,target_key,old_status,new_status,reason,changed_at) "
            "VALUES('entity',?,?,?,?,?)",
            (f"@{username}", old, status, why or None, now),
        )

    def touch_checked(self, tg_id):
        self.c.execute("UPDATE entities SET last_checked=? WHERE tg_id=?", (ts(), tg_id))

    def set_flag(self, name, col, val):
        row = self.find_entity(name)
        if not row:
            return False
        self.c.execute(f"UPDATE entities SET {col}=? WHERE tg_id=?", (1 if val else 0, row["tg_id"]))
        self.commit()
        return True

    def watchlist(self):
        return self.all(
            "SELECT e.*, "
            "(SELECT COUNT(*) FROM evidence v WHERE v.tg_id=e.tg_id) AS ev, "
            f"(SELECT COUNT(*) FROM evidence v WHERE v.tg_id=e.tg_id AND ({_FILES})) AS files, "
            "(SELECT COALESCE(MAX(filesize),0) FROM evidence v WHERE v.tg_id=e.tg_id) AS max_filesize, "
            "(SELECT COUNT(*) FROM entity_edges g WHERE g.src_id=e.tg_id OR g.dst_id=e.tg_id) AS edge_count "
            "FROM entities e WHERE e.watched=1 ORDER BY e.username COLLATE NOCASE"
        )

    def ignored_list(self):
        return self.all("SELECT * FROM entities WHERE ignored=1 ORDER BY username COLLATE NOCASE")

    # ---- evidence ---------------------------------------------------------
    def add_evidence(self, tg_id, link, matched, filename, filesize, msg_date, source_kind="post"):
        now = ts()
        cur = self.c.execute(
            "INSERT OR IGNORE INTO evidence(tg_id,link,matched,filename,filesize,msg_date,seen_at,source_kind) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (tg_id, link, matched, filename, filesize, msg_date, now, source_kind),
        )
        if cur.rowcount > 0:
            eff_dt = msg_date or now
            self.c.execute(
                "UPDATE entities SET last_evidence_at=CASE "
                "WHEN last_evidence_at IS NULL OR last_evidence_at < ? THEN ? ELSE last_evidence_at END "
                "WHERE tg_id=?",
                (eff_dt, eff_dt, tg_id),
            )
        return cur.rowcount > 0

    def evidence_for(self, tg_id):
        return self.all("SELECT * FROM evidence WHERE tg_id=? ORDER BY msg_date DESC, id DESC", tg_id)

    # ---- links / invites / graph edges ------------------------------------
    def add_link(self, handle, src_id, priority=0):
        self.c.execute(
            "INSERT INTO links(handle,src_id,first_seen,priority,mention_count) VALUES(?,?,?,?,1) "
            "ON CONFLICT(handle) DO UPDATE SET "
            "mention_count=mention_count+1, priority=MAX(priority,excluded.priority)",
            (handle.lower(), src_id, ts(), int(priority)),
        )

    def pending_links(self, limit):
        return self.all(
            "SELECT handle, src_id, priority, mention_count FROM links "
            "WHERE resolved=0 ORDER BY priority DESC, mention_count DESC, first_seen ASC LIMIT ?",
            limit,
        )

    def resolve_link(self, handle, note="resolved"):
        self.c.execute(
            "UPDATE links SET resolved=1, resolve_note=? WHERE handle=?",
            (note, handle.lower()),
        )

    def add_edge(self, src_id, dst_key, edge_type, dst_id=None):
        if not src_id or not dst_key:
            return False
        now = ts()
        existing = self.one(
            "SELECT 1 FROM entity_edges WHERE src_id=? AND dst_key=? AND edge_type=?",
            src_id,
            dst_key,
            edge_type,
        )
        self.c.execute(
            "INSERT INTO entity_edges(src_id,dst_key,dst_id,edge_type,first_seen,last_seen,weight) "
            "VALUES(?,?,?,?,?,?,1) ON CONFLICT(src_id,dst_key,edge_type) DO UPDATE SET "
            "dst_id=COALESCE(excluded.dst_id,dst_id), last_seen=excluded.last_seen, weight=weight+1",
            (src_id, dst_key, dst_id, edge_type, now, now),
        )
        return existing is None

    def edges_for(self, tg_id, username):
        out_edges = self.all(
            "SELECT g.*, e.username AS dst_username, e.kind AS dst_kind, e.status AS dst_status "
            "FROM entity_edges g LEFT JOIN entities e ON e.tg_id=g.dst_id "
            "WHERE g.src_id=? ORDER BY g.weight DESC, g.last_seen DESC",
            tg_id,
        )
        in_edges = self.all(
            "SELECT g.*, e.username AS src_username, e.kind AS src_kind, e.status AS src_status "
            "FROM entity_edges g JOIN entities e ON e.tg_id=g.src_id "
            "WHERE g.dst_id=? OR lower(g.dst_key)=lower(?) ORDER BY g.weight DESC, g.last_seen DESC",
            tg_id,
            username,
        )
        return out_edges, in_edges

    def add_invite(self, h, src_id, src_link):
        cur = self.c.execute(
            "INSERT OR IGNORE INTO invites(hash,src_id,src_link,first_seen) VALUES(?,?,?,?)",
            (h, src_id, src_link, ts()),
        )
        return cur.rowcount > 0

    def invites_due(self, limit, recheck_hours):
        cutoff = ts(-1) if recheck_hours <= 0 else ts(recheck_hours)
        return self.all(
            "SELECT hash, state FROM invites WHERE state='pending' OR (state='valid' AND last_checked < ?) "
            "ORDER BY state='valid', last_checked LIMIT ?",
            cutoff,
            limit,
        )

    def set_invite(self, h, state, title=None, about=None, members=None, kind=None, err=None):
        now = ts()
        old = self.one("SELECT state FROM invites WHERE hash=?", h)
        note = f"{now[:10]} became {state}" if old not in (None, "pending", state) else None
        self.c.execute(
            "UPDATE invites SET state=?, title=COALESCE(?,title), about=COALESCE(?,about), "
            "members=COALESCE(?,members), kind=COALESCE(?,kind), last_checked=?, last_error=?, "
            "notes=CASE WHEN ? IS NULL THEN notes ELSE COALESCE(notes||' | ','')||? END WHERE hash=?",
            (state, title, about, members, kind, now, err, note, note, h),
        )
        if old not in (None, "pending", state):
            self.c.execute(
                "INSERT INTO status_history(target_type,target_key,old_status,new_status,reason,changed_at) "
                "VALUES('invite',?,?,?,?,?)",
                (f"+{h}", old, state, err, now),
            )
        return old

    def find_invite(self, h):
        return self.c.execute("SELECT * FROM invites WHERE hash=?", (h,)).fetchone()

    # ---- keyword checkpoint rotation -------------------------------------
    def keywords_due(self, keywords):
        """Return keywords ordered with never-searched / oldest-searched first (checkpoint resume)."""
        rows = {
            r["keyword"]: r["last_searched"] or ""
            for r in self.all("SELECT keyword, last_searched FROM keyword_state")
        }
        return sorted(keywords, key=lambda k: (rows.get(k, "") != "", rows.get(k, "")))

    def mark_keyword_searched(self, kw, hits=0):
        self.c.execute(
            "INSERT INTO keyword_state(keyword,last_searched,hits) VALUES(?,?,?) "
            "ON CONFLICT(keyword) DO UPDATE SET last_searched=excluded.last_searched, hits=hits+excluded.hits",
            (kw, ts(), hits),
        )

    # ---- rate-limit cooldowns --------------------------------------------
    def set_cooldown(self, bucket, seconds, reason=""):
        now_dt = datetime.now(timezone.utc)
        until = (now_dt + timedelta(seconds=max(1, int(seconds)))).isoformat(timespec="seconds")
        self.c.execute(
            "INSERT INTO rate_limits(bucket,blocked_until,last_wait_sec,reason,updated_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(bucket) DO UPDATE SET "
            "blocked_until=excluded.blocked_until, last_wait_sec=excluded.last_wait_sec, "
            "reason=excluded.reason, updated_at=excluded.updated_at",
            (bucket, until, int(seconds), reason[:250], now_dt.isoformat(timespec="seconds")),
        )
        self.commit()

    def cooldown_remaining(self, bucket):
        row = self.c.execute("SELECT * FROM rate_limits WHERE bucket=?", (bucket,)).fetchone()
        if not row:
            return 0, None
        try:
            until = datetime.fromisoformat(row["blocked_until"].replace("Z", "+00:00"))
            if until.tzinfo is None:
                until = until.replace(tzinfo=timezone.utc)
            rem = int((until - datetime.now(timezone.utc)).total_seconds())
        except ValueError:
            rem = 0
        if rem <= 0:
            self.c.execute("DELETE FROM rate_limits WHERE bucket=?", (bucket,))
            self.commit()
            return 0, None
        return rem, row["reason"]

    def active_cooldowns(self):
        out = []
        for r in self.all("SELECT bucket FROM rate_limits ORDER BY bucket"):
            rem, reason = self.cooldown_remaining(r["bucket"])
            if rem > 0:
                out.append({"bucket": r["bucket"], "seconds": rem, "reason": reason})
        return out

    def clear_cooldowns(self):
        cur = self.c.execute("DELETE FROM rate_limits")
        self.commit()
        return cur.rowcount

    # ---- scan run history ------------------------------------------------
    def cleanup_stale_runs(self):
        cur = self.c.execute(
            "UPDATE scan_runs SET ended_at=?, status='interrupted', stop_code='PROCESS_INTERRUPTED', "
            "stop_reason='Previous run did not finish cleanly (process killed or crashed).', "
            "stop_remedy='Run /scan or /recheck to resume from saved checkpoints.' "
            "WHERE status='running'",
            (ts(),),
        )
        if cur.rowcount:
            self.commit()
        return cur.rowcount

    def start_run(self, job_type, trigger):
        cur = self.c.execute(
            "INSERT INTO scan_runs(job_type,trigger,started_at,status) VALUES(?,?,?,'running')",
            (job_type, trigger, ts()),
        )
        self.commit()
        return cur.lastrowid

    def finish_run(self, run_id, stop_info, phase, item, pct, elapsed_sec, summary, stats):
        self.c.execute(
            "UPDATE scan_runs SET ended_at=?, status=?, stop_code=?, stop_reason=?, stop_remedy=?, "
            "last_phase=?, last_item=?, progress_pct=?, elapsed_sec=?, summary=?, stats_json=? WHERE id=?",
            (
                ts(),
                stop_info.status,
                stop_info.code,
                stop_info.reason,
                stop_info.remedy,
                phase,
                item,
                pct,
                round(elapsed_sec, 2),
                summary,
                json.dumps(stats),
                run_id,
            ),
        )
        self.commit()

    def recent_runs(self, limit=10):
        return self.all("SELECT * FROM scan_runs ORDER BY id DESC LIMIT ?", limit)

    def recent_changes(self, limit=20):
        return self.all("SELECT * FROM status_history ORDER BY id DESC LIMIT ?", limit)

    # ---- notes / alerts / search -----------------------------------------
    def add_note(self, name, text):
        row = self.find_entity(name)
        if row:
            self.c.execute(
                "UPDATE entities SET notes=COALESCE(notes||' | ','')||? WHERE tg_id=?",
                (f"{ts()[:10]} {text}", row["tg_id"]),
            )
            self.commit()
        return bool(row)

    def add_invite_note(self, h, text):
        row = self.find_invite(h)
        if row:
            self.c.execute(
                "UPDATE invites SET notes=COALESCE(notes||' | ','')||? WHERE hash=?",
                (f"{ts()[:10]} {text}", h),
            )
            self.commit()
        return bool(row)

    def mark_notified(self, table, keys):
        col = {"entities": "tg_id", "invites": "hash"}[table]
        self.c.executemany(f"UPDATE {table} SET notified=1 WHERE {col}=?", [(k,) for k in keys])
        self.commit()

    def mark_entities_notified(self, id_scores):
        self.c.executemany(
            "UPDATE entities SET notified=1, last_notified_score=MAX(last_notified_score, ?) WHERE tg_id=?",
            [(sc, tid) for tid, sc in id_scores],
        )
        self.commit()

    def error_entities(self, limit=25):
        return self.all(
            "SELECT tg_id, kind, username, fail_count, last_error, last_scanned "
            "FROM entities WHERE fail_count > 0 ORDER BY fail_count DESC, username COLLATE NOCASE LIMIT ?",
            limit,
        )

    def backup_to(self, dest_path):
        dst = sqlite3.connect(str(dest_path))
        try:
            self.c.backup(dst)
        finally:
            dst.close()
        return dest_path

    # ---- queries for reports ----------------------------------------------
    def ranked_entities(self, unnotified=False, include_gone=False, include_ignored=False):
        where = []
        if unnotified:
            where.append("(e.notified=0 OR e.last_notified_score < 75)")
        if not include_gone:
            where.append("e.status!='gone'")
        if not include_ignored:
            where.append("e.ignored=0")
        return self.all(
            "SELECT e.*, "
            "(SELECT COUNT(*) FROM evidence v WHERE v.tg_id=e.tg_id) AS ev, "
            f"(SELECT COUNT(*) FROM evidence v WHERE v.tg_id=e.tg_id AND ({_FILES})) AS files, "
            "(SELECT COALESCE(MAX(filesize),0) FROM evidence v WHERE v.tg_id=e.tg_id) AS max_filesize, "
            "(SELECT COUNT(*) FROM entity_edges g WHERE g.src_id=e.tg_id OR g.dst_id=e.tg_id) AS edge_count "
            "FROM entities e" + (" WHERE " + " AND ".join(where) if where else "")
        )

    def ranked_invites(self, unnotified=False):
        return self.all(
            "SELECT * FROM invites WHERE state='valid'" + (" AND notified=0" if unnotified else "")
        )

    def search_db(self, query, limit=25):
        like = f"%{query.strip()}%"
        ents = self.all(
            "SELECT e.*, "
            "(SELECT COUNT(*) FROM evidence v WHERE v.tg_id=e.tg_id) AS ev, "
            f"(SELECT COUNT(*) FROM evidence v WHERE v.tg_id=e.tg_id AND ({_FILES})) AS files, "
            "(SELECT COALESCE(MAX(filesize),0) FROM evidence v WHERE v.tg_id=e.tg_id) AS max_filesize, "
            "(SELECT COUNT(*) FROM entity_edges g WHERE g.src_id=e.tg_id OR g.dst_id=e.tg_id) AS edge_count "
            "FROM entities e WHERE e.username LIKE ? OR e.title LIKE ? OR e.about LIKE ? "
            "OR e.notes LIKE ? OR EXISTS(SELECT 1 FROM evidence v WHERE v.tg_id=e.tg_id AND "
            "(v.filename LIKE ? OR v.matched LIKE ?)) LIMIT ?",
            like,
            like,
            like,
            like,
            like,
            like,
            limit,
        )
        invs = self.all(
            "SELECT * FROM invites WHERE title LIKE ? OR about LIKE ? OR hash LIKE ? LIMIT ?",
            like,
            like,
            like,
            limit,
        )
        return ents, invs

    def counts(self):
        return {
            t: self.one(f"SELECT COUNT(*) FROM {t}")
            for t in ("entities", "evidence", "invites", "links", "entity_edges", "scan_runs")
        }

    def breakdown(self, table, col):
        return {r[0]: r[1] for r in self.all(f"SELECT {col}, COUNT(*) FROM {table} GROUP BY {col}")}
