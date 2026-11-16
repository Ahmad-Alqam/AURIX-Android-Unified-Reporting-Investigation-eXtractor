"""Deterministic, read-only derivations that make the reports readable.

Everything here is pure Python plus *static, parameter-bound* SQL against the
verified read-only investigation index. Nothing is written, nothing is sent
anywhere, and every figure is computed from indexed records. Where the report
shows a *selection* (rather than the full set) the selection rule is returned
alongside it so the report can disclose it.
"""
from __future__ import annotations

from datetime import datetime, timezone
import re

MONTH_RX = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
AI_RX = re.compile(r"AI media indicator:\s*(.+?)\s*\(([\w\-]+)\)", re.I)
DELTA_RX = re.compile(r"recorded times\s+(\d+)\s+seconds apart", re.I)
DIGITS_ONLY = re.compile(r"^[\W\d_]{0,3}$")

KIND_ORDER = ("communication_media_link", "communication_browsing_link", "cross_app_link", "ai_media_indicator")
STRENGTH_ORDER = {"strong": 0, "moderate": 1, "weak": 2, "unverified": 3}

# Short, accurate labels. Plain-language variants are used by the Case Brief.
KIND_LABELS = {
    "communication_media_link": {
        "short": "Message ↔ file link", "plural": "message ↔ file links",
        "plain": "Messages and stored files that share a link",
        "plain_text": ("A message record and file/download records contain the same web link. "
                       "This can help retrace events but does not show who downloaded a file or why."),
    },
    "communication_browsing_link": {
        "short": "Message ↔ browser URL", "plural": "message ↔ browser URL matches",
        "plain": "Messages and browser history that share an exact link",
        "plain_text": ("A message record and a browser-history record contain the same exact URL "
                       "within 24 hours. The match does not prove who opened the link."),
    },
    "cross_app_link": {
        "short": "Same link in two apps", "plural": "same-link matches across apps",
        "plain": "The same link appears in different applications",
        "plain_text": ("Records from different applications contain the same link. This suggests a "
                       "technical connection, not proof that either app caused an action."),
    },
    "ai_media_indicator": {
        "short": "Visual media observation", "plural": "visual media observations",
        "plain": "Visual media selected for review",
        "plain_text": ("An AI model suggested a visual category in indexed images. These labels are "
                       "unverified and may describe drawings, screenshots or toys."),
    },
}
OTHER_KIND = {"short": "Other rule-based lead", "plural": "other rule-based leads", "plain": "Other records selected by a rule",
              "plain_text": "A rule flagged a relationship worth reviewing; its meaning is not established."}

RULE_LABELS = {
    "message_download_url_v1": "Message URL = file/download URL",
    "message_browser_exact_url_v1": "Same URL in a message and browser visit",
    "cross_application_exact_url_v2": "Same URL in two applications",
    "exact_media_sha256_v2": "Identical image content (SHA-256)",
    "exact_media_path_v1": "Same media path in two records",
    "gemini_media_indicator_v2": "AI image indicator",
}


def short_id(value, head: int = 10, tail: int = 4) -> str:
    """4568e90403…2730 — enough to recognise, full value stays in the register."""
    text = str(value or "")
    prefix = ""
    if ":" in text[:10]:
        prefix, _, text = text.partition(":")
        prefix += ":"
    if len(text) <= head + tail + 1:
        return prefix + text
    return f"{prefix}{text[:head]}…{text[-tail:]}"


def kind_label(kind: str, *, plain: bool = False, plural: bool = False) -> str:
    entry = KIND_LABELS.get(kind, OTHER_KIND)
    return entry["plural" if plural else ("plain" if plain else "short")]


def record_applications(con, record_ids) -> dict:
    """record_id -> application, for naming the two sides of a lead."""
    ids = sorted({str(i) for i in record_ids if i})
    apps: dict = {}
    for chunk in _chunks(ids):
        marks = ",".join("?" * len(chunk))
        for rid, app in con.execute(f"SELECT record_id, application FROM artifacts WHERE record_id IN ({marks})", chunk):
            apps[rid] = app
    return apps


def _chunks(items, size=400):
    items = list(items)
    for i in range(0, len(items), size):
        yield items[i:i + size]


# ---------------------------------------------------------------- findings
def group_findings(findings: list[dict], apps: dict | None = None) -> list[dict]:
    """Collapse near-identical leads without hiding any finding id.

    * AI indicators group by (label, presence).
    * Link leads that share an evidence record (same rule and strength) merge into
      one lead, so one message matched to five files reads as one lead with five
      counterparts. Every finding id and evidence id stays listed (Appendix A).
    """
    apps = apps or {}
    groups: dict = {}
    order: list = []
    # union-find over link findings, keyed per (kind, rule, strength)
    parent: dict = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    link_scope = lambda f: (str(f.get("kind") or ""), f.get("rule_id"), f.get("strength"))
    for f in findings:
        if f.get("kind") == "ai_media_indicator":
            continue
        ev = [str(x) for x in (f.get("evidence_ids") or [])] or [str(f.get("finding_id"))]
        scope = link_scope(f)
        for e in ev:
            union((scope, ev[0]), (scope, e))

    for f in findings:
        kind = str(f.get("kind") or "")
        evidence = [str(x) for x in (f.get("evidence_ids") or [])]
        title = str(f.get("title") or "")
        label = presence = None
        if kind == "ai_media_indicator":
            m = AI_RX.search(title)
            label = (m.group(1).strip().lower() if m else title[:40].lower()) or "object"
            presence = m.group(2) if m else "unspecified"
            key = (kind, f.get("rule_id"), label, presence)
        else:
            scope = link_scope(f)
            anchor = evidence[0] if evidence else str(f.get("finding_id"))
            key = (scope, find((scope, anchor)))
        g = groups.get(key)
        if g is None:
            g = groups[key] = {
                "kind": kind, "rule_id": f.get("rule_id"), "strength": f.get("strength") or "unverified",
                "label": label, "presence": presence,
                "explanation": str(f.get("explanation") or ""), "is_ai": bool(f.get("is_ai_generated")),
                "finding_ids": [], "evidence_ids": [], "deltas": [], "count": 0, "_hits": {},
            }
            order.append(key)
        g["count"] += 1
        g["finding_ids"].append(str(f.get("finding_id")))
        for e in evidence:
            g["_hits"][e] = g["_hits"].get(e, 0) + 1
            if e not in g["evidence_ids"]:
                g["evidence_ids"].append(e)
        m = DELTA_RX.search(str(f.get("explanation") or ""))
        if m:
            g["deltas"].append(int(m.group(1)))

    ordered = sorted(groups.values(), key=lambda g: (
        KIND_ORDER.index(g["kind"]) if g["kind"] in KIND_ORDER else len(KIND_ORDER),
        STRENGTH_ORDER.get(g["strength"], 9), -g["count"], g["label"] or "", g["evidence_ids"][:1]))
    for n, g in enumerate(ordered, 1):
        g["ref"] = f"L{n}"
        hits = g.pop("_hits")
        # the record cited by the most findings is the shared "hub"
        hub = max(g["evidence_ids"], key=lambda e: (hits[e], -g["evidence_ids"].index(e))) if g["evidence_ids"] else None
        g["anchor"] = hub
        peers = [e for e in g["evidence_ids"] if e != hub]
        g["peer_count"] = len(peers)
        if g["kind"] == "ai_media_indicator":
            what = "image" if g["count"] == 1 else "images"
            g["title"] = f'{g["label"].capitalize()} — {str(g["presence"]).replace("_", " ")}'
            g["headline"] = f'{g["count"]} {what} labelled “{g["label"]}” ({str(g["presence"]).replace("_", " ")})'
        elif g["kind"] == "communication_browsing_link":
            # Evidence pairs are browser/message observations. A grouped finding
            # may include multiple history rows for a single message; never call
            # the rows independent confirmations or assert a person opened a link.
            message_apps = sorted({apps.get(e, "") for e in g["evidence_ids"]
                                   if apps.get(e, "") not in ("", "Chrome", "Browser / Unspecified")})
            app_name = message_apps[0] if len(message_apps) == 1 else "Communication"
            browser_apps = sorted({apps.get(e, "") for e in g["evidence_ids"]
                                   if apps.get(e, "") in ("Chrome", "Browser / Unspecified")})
            browser = browser_apps[0] if len(browser_apps) == 1 else "browser"
            g["title"] = f"{app_name} message ↔ {browser} history"
            g["headline"] = (f"{g['count']} exact message/browser URL pair(s); "
                             "records have timestamps within 24 hours, but do not prove who navigated")
        elif g["kind"] in ("communication_media_link", "cross_app_link"):
            hub_app = apps.get(hub, "record")
            peer_apps = sorted({apps.get(e, "") for e in peers} - {""})
            peer_name = peer_apps[0] if len(peer_apps) == 1 else ("other applications" if peer_apps else "record")
            noun = "file record" if g["kind"] == "communication_media_link" else f"{peer_name} record"
            g["title"] = (f"{hub_app} record ↔ {len(peers)} {noun}{'s' if len(peers) != 1 else ''}"
                          if peers else f"{hub_app} record")
            g["headline"] = ("Each linked message/file pair has an exact URL match; different pairs may match different URLs"
                             if g["kind"] == "communication_media_link"
                             else "The same normalized URL appears in two independently attributed applications")
        else:
            g["title"] = kind_label(g["kind"]) if g["kind"] else "Rule-generated lead"
            g["headline"] = g["explanation"][:160]
        g["delta_text"] = (f"{min(g['deltas'])}–{max(g['deltas'])} s apart" if len(set(g["deltas"])) > 1
                           else (f"{g['deltas'][0]} s apart" if g["deltas"] else None))
        g["kind_label"] = kind_label(g["kind"])
        g["rule_label"] = RULE_LABELS.get(g["rule_id"], g["rule_id"] or "—")
    return ordered


def ai_indicator_table(groups: list[dict]) -> list[dict]:
    rows = [{"label": g["label"], "presence": g["presence"], "images": g["count"], "ref": g["ref"]}
            for g in groups if g["kind"] == "ai_media_indicator"]
    return sorted(rows, key=lambda r: (r["label"], r["presence"]))


def lead_counts(groups: list[dict]) -> list[dict]:
    """Per-kind totals counted in *findings* (not groups), for stat strips."""
    totals: dict = {}
    for g in groups:
        t = totals.setdefault(g["kind"], {"kind": g["kind"], "findings": 0, "groups": 0})
        t["findings"] += g["count"]
        t["groups"] += 1
    return sorted(totals.values(), key=lambda t: (
        KIND_ORDER.index(t["kind"]) if t["kind"] in KIND_ORDER else 99, t["kind"]))


# ----------------------------------------------------------- relationships
def relationship_groups(con, limit: int = 14) -> dict:
    """Group *all* relationships by (rule, kind, strength, app pair)."""
    rows = con.execute("""
        SELECT r.rule_id, r.shared_kind, r.strength, MIN(l.application, rh.application) AS left_application,
               MAX(l.application, rh.application) AS right_application, COUNT(*) AS n,
               MIN(r.relationship_id) AS example_id,
               MIN(ABS(julianday(l.timestamp_utc)-julianday(rh.timestamp_utc)))*86400.0 AS delta_min,
               MAX(ABS(julianday(l.timestamp_utc)-julianday(rh.timestamp_utc)))*86400.0 AS delta_max
        FROM relationships r
        JOIN artifacts l ON l.record_id=r.left_record_id
        JOIN artifacts rh ON rh.record_id=r.right_record_id
        GROUP BY r.rule_id, r.shared_kind, r.strength, MIN(l.application, rh.application), MAX(l.application, rh.application)
        ORDER BY CASE r.rule_id WHEN 'message_download_url_v1' THEN 0
                                WHEN 'cross_application_exact_url_v2' THEN 1 ELSE 2 END,
                 CASE r.strength WHEN 'strong' THEN 0 WHEN 'moderate' THEN 1 ELSE 2 END,
                 n DESC, r.rule_id, left_application, right_application""").fetchall()
    total_groups = len(rows)
    out = []
    for row in rows[:limit]:
        g = dict(row)
        ex = con.execute("""
            SELECT r.left_record_id, r.right_record_id, l.preview AS left_preview, rh.preview AS right_preview,
                   l.timestamp_utc AS left_time, rh.timestamp_utc AS right_time
            FROM relationships r JOIN artifacts l ON l.record_id=r.left_record_id
            JOIN artifacts rh ON rh.record_id=r.right_record_id
            WHERE r.relationship_id=?""", (g["example_id"],)).fetchone()
        g["example"] = dict(ex) if ex else {}
        g["rule_label"] = RULE_LABELS.get(g["rule_id"], g["rule_id"])
        g["delta_min"] = None if g["delta_min"] is None else int(round(g["delta_min"]))
        g["delta_max"] = None if g["delta_max"] is None else int(round(g["delta_max"]))
        out.append(g)
    by_kind = [dict(r) for r in con.execute(
        "SELECT shared_kind, strength, COUNT(*) AS n FROM relationships GROUP BY shared_kind, strength "
        "ORDER BY shared_kind, CASE strength WHEN 'strong' THEN 0 WHEN 'moderate' THEN 1 ELSE 2 END")]
    return {"groups": out, "total_groups": total_groups, "hidden_groups": max(0, total_groups - limit),
            "by_kind_strength": by_kind}


# ---------------------------------------------------------------- timeline
def activity_series(con, months: int = 12) -> dict:
    """Investigator-view events per UTC month: the latest ``months`` + an 'earlier' bucket."""
    rows = [(m, c) for m, c in con.execute(
        "SELECT substr(timestamp_utc,1,7), COUNT(*) FROM artifacts "
        "WHERE investigator_timeline=1 AND timestamp_status='parsed_utc' AND timestamp_utc IS NOT NULL "
        "GROUP BY 1 ORDER BY 1") if m and MONTH_RX.match(m)]
    if not rows:
        return {"bars": [], "earlier": 0, "first": None, "last": None, "total": 0}
    last_y, last_m = map(int, rows[-1][0].split("-"))
    window = []
    y, m = last_y, last_m
    for _ in range(months):
        window.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    window.reverse()
    counts = dict(rows)
    earlier = sum(c for mm, c in rows if mm < window[0])
    bars = [(w, counts.get(w, 0)) for w in window]
    return {"bars": bars, "earlier": earlier, "first": rows[0][0], "last": rows[-1][0],
            "total": sum(c for _, c in rows), "window": months}


def time_span(con) -> dict:
    row = con.execute("SELECT MIN(timestamp_utc), MAX(timestamp_utc) FROM artifacts "
                      "WHERE timestamp_status='parsed_utc' AND timestamp_utc IS NOT NULL").fetchone()
    return {"earliest": row[0], "latest": row[1]}


def temporal_audit(con, *, as_of_utc: str) -> dict:
    """Audit plausible UTC values without rewriting evidence or guessing intent.

    A parsed UTC timestamp can be a file metadata value, a calendar date,
    device clock drift, or an epoch sentinel. Neither parsed_utc nor a source
    hash guarantees that its date is a real user-activity time.
    """
    # UTC strings in this index are ISO 8601 and lexically sortable.
    low = "1971-01-01T00:00:00Z"
    # Future relative to report generation, not to any hardcoded system year.
    future = as_of_utc.replace(" UTC", "Z").replace(" ", "T")
    conditions = [
        ("epoch_or_legacy", "timestamp_utc < ?", low),
        ("future_relative_to_report", "timestamp_utc > ?", future),
    ]
    summary = []
    examples = []
    for kind, clause, cutoff in conditions:
        where = f"timestamp_status='parsed_utc' AND timestamp_utc IS NOT NULL AND {clause}"
        count = con.execute("SELECT COUNT(*) FROM artifacts WHERE " + where, (cutoff,)).fetchone()[0]
        summary.append({"kind": kind, "count": count})
        order = "ASC" if kind == "epoch_or_legacy" else "DESC"
        rows = con.execute(
            "SELECT timestamp_utc,application,event_type,category,source_export,source_row,record_id "
            f"FROM artifacts WHERE {where} ORDER BY timestamp_utc {order},record_id LIMIT 4",
            (cutoff,),
        )
        for r in rows:
            item = dict(r)
            item['flag'] = kind
            examples.append(item)
    return {'summary': summary, 'examples': examples,
            'count': sum(x['count'] for x in summary),
            'note': ('These are indexed time fields, not necessarily device actions. '
                     'Review original source/export columns before calling a date invalid; '
                     '1970 may represent an epoch sentinel and future values may be schedule or file metadata.')}


def linked_events(con, record_ids, limit: int = 14) -> list[dict]:
    """Timestamped records that a lead or relationship points at, oldest first."""
    ids = sorted({str(i) for i in record_ids if i})
    found: dict = {}
    for chunk in _chunks(ids):
        marks = ",".join("?" * len(chunk))
        for r in con.execute(
                "SELECT record_id,timestamp_utc,application,event_type,category,source_export,source_row,"
                "preview,source_context FROM artifacts "
                f"WHERE record_id IN ({marks}) AND timestamp_utc IS NOT NULL AND timestamp_status='parsed_utc'",
                chunk):
            found[r["record_id"]] = dict(r)
    ordered = sorted(found.values(), key=lambda r: (r["timestamp_utc"], r["record_id"]))
    return ordered[:limit]


def _informative(event: dict) -> bool:
    text = str(event.get("preview") or "").strip()
    return bool(text) and not DIGITS_ONLY.match(text)


def curate_chronology(linked: list[dict], highlights: list[dict], *, spread: int = 8) -> dict:
    """Linked events first (why they matter), then an even time-spread of highlights.

    Selection rule is returned verbatim so the report can print it.
    """
    seen = {e["record_id"] for e in linked}
    pool = [e for e in highlights if e["record_id"] not in seen and _informative(e)]
    if spread <= 0:
        chosen = []
    elif len(pool) <= spread:
        chosen = pool
    else:
        idx = sorted({round(i * (len(pool) - 1) / (spread - 1)) for i in range(spread)})
        chosen = [pool[i] for i in idx]
    rows = [dict(e, basis="linked") for e in linked] + [dict(e, basis="sample") for e in chosen]
    rows.sort(key=lambda e: (e["timestamp_utc"], e["record_id"]))
    return {
        "rows": rows,
        "linked_count": len(linked), "sample_count": len(chosen),
        "rule": ("Selected source records are explicitly cited by a finding or "
                 "documented message/file link. Ordinary browsing matches and "
                 "background events are not sampled as case evidence. "
                 "The prioritized highlight set is in AURIX_All_Highlights.csv; the full index is in investigation.db." if spread <= 0 else
                 "Rows marked “Linked” are timestamped records cited by a finding or relationship. "
                 "Rows marked “Sample” are an even time-spread of high-priority timeline highlights, "
                 "excluding records whose preview is empty or only digits/symbols. "
                 "The complete set is in AURIX_All_Highlights.csv."),
    }


# ------------------------------------------------------- narrative helpers
OK_INTEGRITY = {"ok", "passed", "pass", "verified", "unchanged", "intact", "complete", "completed"}


def attention_items(*, acquisition: dict, image: dict, timestamp_status: list[dict],
                    media_issues: list, saved_ai: list) -> list[dict]:
    """Facts a reader must not miss. Level: warn | info."""
    items = []
    scan = str(acquisition.get("scan_status") or "").lower()
    warns = acquisition.get("warnings")
    if scan and scan not in ("not specified", "completed", "complete"):
        extra = f" with {warns} warning(s)" if warns else ""
        items.append({"level": "warn", "title": "Acquisition scan incomplete",
                      "text": f"The source acquisition reported scan status “{acquisition.get('scan_status')}”{extra}. "
                              "The original collection may be incomplete even though the saved index passes its own checks."})
    post = str(acquisition.get("post_integrity_status") or "").lower()
    details=acquisition.get('integrity_details') or {}
    changed=details.get('changed_or_unavailable')
    uncovered=details.get('uncovered_candidate_records')
    if isinstance(changed,int) and changed > 0:
        items.append({"level":"warn", "title":"Collected evidence hash mismatch or unavailable",
                      "text":f"{changed} collected file(s) failed post-analysis re-verification. "
                             "Investigate before relying on affected sources."})
    elif isinstance(uncovered,int) and uncovered > 0:
        items.append({"level":"info", "title":"Partial acquisition coverage — collected hashes checked",
                      "text":f"{uncovered} candidate(s) were not collected or had no SHA-256 baseline; "
                             "this does not mean the collected files changed. The original manifest preserves the exclusions."})
    elif post and post != "not specified" and post not in OK_INTEGRITY and post != 'verified_partial_coverage':
        items.append({"level": "warn", "title": "Post-analysis integrity requires review",
                      "text": f"The legacy status is “{acquisition.get('post_integrity_status')}”. "
                              "Consult the original manifest's changed_or_unavailable count."})
    cov, status = image.get("coverage_pct"), str(image.get("status") or "")
    if (cov is not None and cov < 100) or status not in ("", "completed", "not recorded"):
        rem = image.get("remaining")
        gap = f" {rem:,} image(s) were not processed and must not be treated as cleared." if isinstance(rem, int) and rem > 0 else \
            " Unprocessed images must not be treated as cleared."
        pct = f"{cov}% coverage" if cov is not None else "coverage unknown"
        api_limited = status in ('paused_api_error','paused_quota','rate_limited')
        items.append({"level": "info" if api_limited else "warn",
                      "title": "Image API limitation" if api_limited else "Image processing incomplete",
                      "text": (f"The external image API paused at {pct}; saved results are preserved." if api_limited
                               else f"The image-processing stage ended as “{status}” with {pct}.") + gap})
    missing = sum(r["count"] for r in timestamp_status if r.get("timestamp_status") in ("missing", "unknown_timezone"))
    if missing:
        items.append({"level": "info", "title": "Timestamps not placed on the UTC timeline",
                      "text": f"{missing:,} normalized observation(s) have a missing or ambiguous timezone and are "
                              "not assumed to represent UTC events."})
    if media_issues:
        items.append({"level": "warn", "title": "Image classification conflicts",
                      "text": f"{len(media_issues)} image record(s) carry a classification-quality flag (see section 6)."})
    # Older contextual narratives remain stored in report JSON for provenance;
    # they are not findings and should not be promoted as a warning in the brief.
    return items


def key_observations(*, overview: dict, audit: dict, groups: list[dict], rels: dict, span: dict,
                     image: dict) -> list[str]:
    """Factual one-liners for the executive summary (no inference about intent)."""
    obs = []
    lc = lead_counts(groups)
    if lc:
        parts = ", ".join(f'{t["findings"]} {kind_label(t["kind"], plural=True)}' for t in lc)
        shown = sum(t["findings"] for t in lc)
        total = int(overview.get("findings") or shown)
        ai_count = sum(t["findings"] for t in lc if t["kind"] == "ai_media_indicator")
        linked_count = shown - ai_count
        summary = (f"{shown:,} findings are displayed: {linked_count:,} rule-based correlation leads and "
                   f"{ai_count:,} unverified AI-media indicators ({parts}). "
                   "The technical relationship count is separate; not every technical match becomes a finding.")
        if total > shown:
            summary += f" {total - shown:,} additional findings appear only in the complete CSV annex."
        obs.append(summary)
    total_rel = sum(r["n"] for r in rels.get("by_kind_strength", []))
    if total_rel:
        kinds: dict = {}
        for r in rels["by_kind_strength"]:
            kinds[r["shared_kind"]] = kinds.get(r["shared_kind"], 0) + r["n"]
        parts = ", ".join(f"{n} by {k.replace('_', ' ')}" for k, n in sorted(kinds.items(), key=lambda kv: -kv[1]))
        obs.append(f"{total_rel} exact-identifier relationships were found ({parts}); matches do not establish causality.")
    first, last = span.get("earliest"), span.get("latest")
    if first and last:
        obs.append(f"Indexed UTC timestamp fields span {first[:10]} to {last[:10]}; these include metadata and are not all user actions.")
    if isinstance(image.get("processed"), int) and isinstance(image.get("candidates"), int):
        obs.append(f"Image analysis covered {image['processed']:,} of {image['candidates']:,} candidate images; "
                   "labels are unverified model output.")
    return obs


def acquisition_assessment(acquisition: dict) -> dict:
    """Explain historical post-analysis manifest flags without laundering failures."""
    details = acquisition.get("integrity_details") or {}
    matched, changed, missed = (details.get("matched"), details.get("changed_or_unavailable"),
                                details.get("uncovered_candidate_records"))
    scan = str(acquisition.get("scan_status") or "not specified").lower()
    if isinstance(matched, int) and isinstance(changed, int) and isinstance(missed, int):
        if changed:
            summary = (f"{matched:,} collected files matched their recorded SHA-256 values; "
                       f"{changed:,} collected file(s) failed or could not be re-verified; "
                       f"{missed:,} candidate(s) were not covered by a verified baseline.")
            return {"label": "Collected-file integrity requires review", "summary": summary, "level": "warn"}
        failed = (acquisition.get("collection_details") or {}).get("failed_candidate_files")
        gap = (f"{failed:,} discovered candidate file(s) failed collection. "
               if isinstance(failed, int) and failed == missed and failed > 0 else
               f"{missed:,} candidate(s) were not collected or lacked a verified baseline. ")
        summary = (f"{matched:,} collected files matched their recorded SHA-256 values; "
                   "none of those collected hashes were reported changed. " + gap +
                   "Hash verification applies only to the collected subset, not the whole phone.")
        return {"label": "Verified collected subset; incomplete acquisition" if missed or scan == "incomplete"
                else "Collected subset verified", "summary": summary,
                "level": "warn" if missed or scan == "incomplete" else "info"}
    return {"label": "Acquisition integrity not fully assessed",
            "summary": "The available manifest does not establish complete-device coverage. "
                       "Consult the original candidate statuses and hash checks.", "level": "warn"}


def utc_parts(stamp: str | None) -> tuple[str, str]:
    """('2026-11-04', '16:12:52') from an ISO-8601 UTC stamp."""
    if not stamp:
        return ("—", "")
    s = str(stamp)
    date, _, rest = s.partition("T")
    return (date, rest.rstrip("Z").split(".")[0])


def human_month(code: str) -> str:
    try:
        return datetime.strptime(code, "%Y-%m").replace(tzinfo=timezone.utc).strftime("%b %y")
    except ValueError:
        return code


def cover_chips(*, verification: dict, acquisition: dict, image: dict) -> list[tuple]:
    """Three honest status chips for the cover: (css, label, value)."""
    ok = verification.get("sqlite_integrity") == "ok" and bool(verification.get("original_normalized_sha256_verified"))
    scan = str(acquisition.get("scan_status") or "").lower()
    warns = acquisition.get("warnings")
    scan_txt = str(acquisition.get("scan_status") or "Not specified").replace("_", " ").capitalize()
    details = acquisition.get("integrity_details") or {}
    matched, changed, uncovered = (details.get("matched"), details.get("changed_or_unavailable"),
                                    details.get("uncovered_candidate_records"))
    if isinstance(matched, int) and isinstance(changed, int) and changed == 0:
        if isinstance(uncovered, int) and uncovered > 0:
            failed = (acquisition.get("collection_details") or {}).get("failed_candidate_files")
            tail = "failed collection" if isinstance(failed, int) and failed == uncovered else "unverified"
            scan_txt = f"Partial: {matched:,} verified; {uncovered:,} {tail}"
        elif scan in ("complete", "completed"):
            scan_txt = f"{matched:,} collected files verified"
    elif warns:
        scan_txt += f" · {warns} warning{'s' if warns != 1 else ''}"
    cov = image.get("coverage_pct")
    return [
        ("" if ok else "bad", "Index integrity", "Verified" if ok else "Not verified"),
        ("warn" if (scan not in ("complete", "not specified") or warns) else "", "Acquisition", scan_txt),
        ("" if image.get('status')=='paused_api_error' else ("warn" if (cov is not None and cov < 100) else ""),
         "Image service coverage", f"{cov}% · API limit" if image.get('status')=='paused_api_error' else (f"{cov}%" if cov is not None else "n/a")),
    ]


TS_STYLE = {"parsed_utc": ("seg-a", "a", "usable on the UTC timeline"),
            "unknown_timezone": ("seg-b", "b", "not assumed to be a UTC event"),
            "missing": ("seg-c", "c", "not assumed to be a UTC event")}


def chart_inputs(*, categories: list[dict], applications: list[dict], timestamp_status: list[dict],
                 rel_summary: dict) -> dict:
    """Plain lists the SVG helpers and templates can consume directly."""
    kinds: dict = {}
    strengths: dict = {}
    for r in rel_summary.get("by_kind_strength", []):
        kinds[r["shared_kind"]] = kinds.get(r["shared_kind"], 0) + r["n"]
        strengths[r["strength"]] = strengths.get(r["strength"], 0) + r["n"]
    ts = []
    for t in timestamp_status:
        seg, legend, note = TS_STYLE.get(t["timestamp_status"], ("seg-d", "d", "see manifest"))
        ts.append({"label": str(t["timestamp_status"]).replace("_", " "), "count": t["count"],
                   "seg": seg, "legend": legend, "note": note})
    return {
        "categories": [(str(c["category"]).replace("_", " "), c["count"]) for c in categories],
        "applications": [(str(a["application"]), a["count"]) for a in applications],
        "rel_kinds": sorted(((k.replace("_", " "), n) for k, n in kinds.items()), key=lambda kv: -kv[1]),
        "rel_strengths": sorted(strengths.items(), key=lambda kv: STRENGTH_ORDER.get(kv[0], 9)),
        "timestamps": ts,
        "timestamp_parts": [(t["label"], t["count"], t["seg"]) for t in ts],
    }
