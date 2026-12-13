"""Explainable 0-100 threat risk scoring & severity classification (ranking aid, NOT legal proof)."""
from datetime import datetime, timezone

CRITICAL_SIGNALS = {
    "aadhaar",
    "aadhar",
    "pan card",
    "pan info",
    "passport",
    "ssn",
    "cvv",
    "credit card",
    "bank",
    "banking",
    "otp",
    "kyc",
    "cdr",
    "imei",
    "voter",
    "sim info",
    "vehicle info",
    "number info",
    "stealer",
    "redline",
    "raccoon",
    "lumma",
    "fullz",
}

HIGH_SIGNALS = {
    "breach",
    "leak",
    "leaked",
    "dump",
    "dumps",
    "combo",
    "combolist",
    "logs",
    "lookup",
    "database",
    "osint",
    "sql",
    "dox",
    "crack",
    "cracked",
    "exfiltrated",
}


def severity_label(total):
    if total >= 75:
        return "CRITICAL"
    if total >= 50:
        return "HIGH"
    if total >= 25:
        return "MEDIUM"
    if total >= 10:
        return "LOW"
    return "INFO"


def _matched_keywords(text, kws):
    t = (text or "").lower()
    pool = set(kws or ()) | CRITICAL_SIGNALS | HIGH_SIGNALS
    return [k for k in pool if k in t]


def _profile_points(text, kws):
    hits = _matched_keywords(text, kws)
    pts = 0
    for h in hits:
        if h in CRITICAL_SIGNALS:
            pts += 10
        elif h in HIGH_SIGNALS:
            pts += 6
        else:
            pts += 4
    return min(28, pts), hits


def _members_points(members):
    m = members or 0
    if m >= 100_000:
        return 12
    if m >= 50_000:
        return 10
    if m >= 10_000:
        return 7
    if m >= 1_000:
        return 4
    if m >= 100:
        return 2
    return 0


def _recency_points(last_evidence_at):
    if not last_evidence_at:
        return 0
    try:
        dt = datetime.fromisoformat(last_evidence_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        days = (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
    except ValueError:
        return 0
    if days <= 7:
        return 6
    if days <= 30:
        return 3
    return 0


def score_details(row, kws, ev=None, files=None, max_filesize=None, edge_count=None):
    """Compute explainable 0-100 risk score and component breakdown."""
    keys = row.keys() if hasattr(row, "keys") else ()
    ev = row["ev"] if ev is None and "ev" in keys else (ev or 0)
    files = row["files"] if files is None and "files" in keys else (files or 0)
    max_filesize = (
        row["max_filesize"]
        if max_filesize is None and "max_filesize" in keys
        else (max_filesize or 0)
    )
    edge_count = (
        row["edge_count"]
        if edge_count is None and "edge_count" in keys
        else (edge_count or 0)
    )
    last_ev = row["last_evidence_at"] if "last_evidence_at" in keys else None
    ext_domains = (row["ext_domains"] or "") if "ext_domains" in keys else ""
    pay_flags = (row["payment_flags"] or "") if "payment_flags" in keys else ""

    profile_txt = " ".join(x for x in (row["username"], row["title"], row["about"]) if x)
    prof_pts, hits = _profile_points(profile_txt, kws)

    ev_pts = min(24, ev * 5)
    file_pts = min(16, files * 6)
    if max_filesize >= 100_000_000:
        file_pts += 6
    elif max_filesize >= 10_000_000:
        file_pts += 4
    elif max_filesize >= 1_000_000:
        file_pts += 2
    file_pts = min(22, file_pts)

    mem_pts = _members_points(row["members"])
    net_pts = min(8, edge_count * 2 + (2 if ext_domains else 0) + (2 if pay_flags else 0))
    rec_pts = _recency_points(last_ev)

    total = min(100, prof_pts + ev_pts + file_pts + mem_pts + net_pts + rec_pts)
    breakdown = []
    if prof_pts:
        breakdown.append(("Profile keywords", prof_pts))
    if ev_pts:
        breakdown.append((f"Evidence posts ({ev})", ev_pts))
    if file_pts:
        breakdown.append((f"Data files ({files})", file_pts))
    if mem_pts:
        breakdown.append(("Audience reach", mem_pts))
    if net_pts:
        breakdown.append(("Network & attribution", net_pts))
    if rec_pts:
        breakdown.append(("Recent activity", rec_pts))

    return {
        "score": total,
        "severity": severity_label(total),
        "breakdown": breakdown,
        "profile_hits": sorted(hits),
    }


def score(row, kws, ev=None, files=None, max_filesize=None, edge_count=None):
    return score_details(row, kws, ev=ev, files=files, max_filesize=max_filesize, edge_count=edge_count)["score"]


def invite_score(row, kws):
    text = " ".join(x for x in (row["title"], row["about"]) if x)
    prof_pts, _ = _profile_points(text, kws)
    mem_pts = _members_points(row["members"])
    # Weight invites up cleanly onto 0-100 scale
    return min(100, prof_pts * 2 + mem_pts * 2)
