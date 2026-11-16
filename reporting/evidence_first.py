"""Evidence-first presentation for AURIX reports.

Narratives are assembled only from source-linked relationship rows. They are
read-only presentations, not new findings, indicators of suspiciousness, or
attribution to a device user. Matching pairs may be duplicate observations.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any


def _timestamp(value: Any) -> str:
    text = str(value or '')
    return text[:19].replace('T', ' ') + ' UTC' if len(text) >= 19 else (text or 'time not recorded')


def _delta(left: str | None, right: str | None) -> int | None:
    try:
        a = datetime.fromisoformat(str(left).replace('Z', '+00:00'))
        b = datetime.fromisoformat(str(right).replace('Z', '+00:00'))
        if not a.tzinfo or not b.tzinfo:
            return None
        return round(abs((a - b).total_seconds()))
    except (TypeError, ValueError, AttributeError):
        return None


def _source(row: dict, prefix: str) -> dict:
    return {'application': str(row.get(f'{prefix}_application') or 'Unspecified source'),
            'preview': str(row.get(f'{prefix}_preview') or '').strip(),
            'time': str(row.get(f'{prefix}_time') or ''),
            'export': str(row.get(f'{prefix}_source') or 'Unspecified export'),
            'row': row.get(f'{prefix}_source_row'),
            'id': str(row.get(f'{prefix}_record_id') or '')}


def evidence_stories(correlations: list[dict], *, max_stories: int = 6,
                     include_browser: bool = False) -> list[dict]:
    """Collapse many relationship rows into a small number of documented cases.

    Distinguish unique source records from pair counts; do not infer user
    behavior, independently corroborated events, or a single URL when rows
    share different URLs. Optional `shared_value_digest` avoids exposing URLs.
    """
    buckets: dict[tuple[str, str, str], dict] = {}
    for rel in correlations:
        rule = rel.get('rule_id')
        if rule not in ('message_download_url_v1', 'message_browser_exact_url_v1'):
            continue
        # Exact communication/browser URLs are routine technical associations.
        # An explicit analyst call can examine them, but they do not appear as
        # report evidence stories by default; file/download matches remain.
        if rule == 'message_browser_exact_url_v1' and not include_browser:
            continue
        left, right = _source(rel, 'left'), _source(rel, 'right')
        if rule == 'message_browser_exact_url_v1':
            # Browser-side rows may have normalized HTML page titles, so use
            # attribution rather than assuming the URL is in `preview`.
            def is_browser(v):
                return v['application'] in ('Chrome', 'Browser / Unspecified')
            if is_browser(left) == is_browser(right):
                continue  # do not infer message-vs-browser from ambiguous sides
            msg, peer = (right, left) if is_browser(left) else (left, right)
            kind = 'message_browser'
        else:
            if left['application'] == 'Android Shared Storage' and right['application'] != 'Android Shared Storage':
                msg, peer = right, left
            else:
                msg, peer = left, right
            kind = 'message_file'
        if not msg['id'] or not peer['id'] or msg['id'] == peer['id']:
            continue
        # Group only a message+shared URL fingerprint when the digest is present.
        # Older report snapshots lack it; those are conservatively grouped per
        # message but we never claim one common URL across all peers.
        key = (kind, msg['id'], (str(rel.get('shared_value_digest') or 'unavailable')
                                 if kind == 'message_browser' else 'group_same_message'))
        if key not in buckets:
            buckets[key] = {'kind': kind, 'message': msg, 'peers': [],
                            'record_ids': [msg['id']], 'relationship_ids': [],
                            'deltas': [], 'pair_count': 0}
        bucket = buckets[key]
        rel_id = str(rel.get('relationship_id') or '')
        if rel_id and rel_id in bucket['relationship_ids']:
            continue
        if rel_id:
            bucket['relationship_ids'].append(rel_id)
        bucket['pair_count'] += 1
        if peer['id'] not in bucket['record_ids']:
            bucket['record_ids'].append(peer['id'])
            bucket['peers'].append(peer)
        delta = _delta(msg['time'], peer['time'])
        if delta is not None:
            bucket['deltas'].append(delta)

    def importance(story: dict) -> tuple:
        return (0 if story['kind'] == 'message_file' else 1, -len(story['peers']), story['message']['id'])

    result = []
    for b in sorted(buckets.values(), key=importance)[:max_stories]:
        msg, peers = b['message'], b['peers']
        count = len(peers)
        files = [v['preview'] for v in peers if v['preview']]
        if b['kind'] == 'message_file':
            title = f"{msg['application']} message ↔ {count} file/download record{'s' if count != 1 else ''}"
            observation = (f"A {msg['application']} message artifact recorded at {_timestamp(msg['time'])} "
                           f"has a separately matched exact URL in each of {count} file/download metadata row{'s' if count != 1 else ''}."
                           + (f" Associated filenames: {', '.join(files[:5])}." if files else ''))
            interpretation = ('This documents matching URL values in stored records. It does not establish '
                              'that the files were downloaded, transmitted, or handled by a particular person.')
        else:
            title = f"{msg['application']} message ↔ {count} browser-history row{'s' if count != 1 else ''}"
            observation = (f"A {msg['application']} message artifact recorded at {_timestamp(msg['time'])} "
                           f"has an exact-URL match with {count} browser-history row{'s' if count != 1 else ''}.")
            interpretation = ('The matching entries document the same URL in communication and browser sources; '
                              'they do not establish who opened or read it. Multiple browser rows may reflect one event.')
        if b['deltas']:
            if len(set(b['deltas'])) == 1:
                observation += f" Recorded times are {b['deltas'][0]} seconds apart."
            else:
                observation += f" Recorded times are {min(b['deltas'])}–{max(b['deltas'])} seconds apart."
        result.append({**b, 'title': title, 'observation': observation,
                       'interpretation': interpretation, 'peer_count': count})
    return result


def evidence_overview(stories: list[dict]) -> dict:
    return {'groups': len(stories),
            'file_groups': sum(s['kind']=='message_file' for s in stories),
            'browser_groups': sum(s['kind']=='message_browser' for s in stories),
            'file_rows': sum(s['peer_count'] for s in stories if s['kind']=='message_file'),
            'browser_rows': sum(s['peer_count'] for s in stories if s['kind']=='message_browser')}


def varied_media(exhibits: list[dict], *, limit: int = 3, allowed_labels=None) -> list[dict]:
    """One hash-verified thumbnail per model-label category, if available."""
    chosen, labels, hashes = [], set(), set()
    permitted = set(allowed_labels or [])
    # Prefer hash-verified source files with labels represented among the
    # actual indexed AI findings; do not crowd a brief with unrelated images.
    ordered = [x for x in exhibits if x.get('label') in permitted] if permitted else exhibits
    for ex in ordered:
        label = str(ex.get('label') or 'unclassified')
        sha = ex.get('source_sha256')
        if label in labels or not sha or sha in hashes:
            continue
        labels.add(label)
        hashes.add(sha)
        chosen.append(ex)
        if len(chosen) == limit:
            break
    return chosen

# A contextual excerpt is not an extra finding: it is a source record recorded
# near a cited message. No cross-app conversation/thread is inferred from time.
_CONTEXT_TERMS = {
    'photographs': ('photo', 'picture', 'image', 'screenshot'),
    'saved copies': ('download', 'saved', 'copy', 'stored', 'files'),
    'weapons mentioned in messages': ('handgun', 'gun', 'rifle', 'knife', 'weapon'),
    'places or vehicles': ('car', 'vehicle', 'location', 'place'),
    'a bag': ('bag',),
}


def _matched_terms(quote: str) -> list[str]:
    import re
    text = str(quote or '').lower()
    return [label for label, tokens in _CONTEXT_TERMS.items()
            if any(re.search(r'(?<!\w)' + re.escape(word) + r'\w*(?!\w)', text)
                   for word in tokens)]


def contextual_messages(con, stories: list[dict], *, minutes: int = 6,
                        max_messages: int = 12) -> list[dict]:
    """Select short, attributed messages near a *documented* source link.

    This is deliberately conservative: no anchor => no synthetic story. The
    selection omits routine nearby texts in favour of relevant source words,
    always retaining a valid anchor regardless of keyword detection.
    """
    if not stories:
        return []
    primary = next((s for s in stories if s['kind'] == 'message_file'), stories[0])
    anchor = primary['message']
    if not anchor.get('time') or not anchor.get('id'):
        return []
    import sqlite3
    try:
        con.row_factory = sqlite3.Row
        rows = con.execute("""
          SELECT record_id,application,event_type,preview,timestamp_utc,
                 source_export,source_row
          FROM artifacts
          WHERE source_type='normalized' AND category='communications'
            AND (event_type LIKE '%message%' OR event_type LIKE '%chat%')
            AND timestamp_utc IS NOT NULL AND julianday(timestamp_utc) IS NOT NULL
            AND abs((julianday(timestamp_utc) - julianday(?)) * 1440) <= ?
            AND preview IS NOT NULL AND length(trim(preview)) >= 12
          ORDER BY timestamp_utc,record_id LIMIT 160
        """, (anchor['time'], minutes)).fetchall()
    except (sqlite3.DatabaseError, KeyError, ValueError):
        return []
    from .data import safe_preview
    candidates = []
    for row in rows:
        r = dict(row)
        r['preview'] = safe_preview(r.get('preview'), 300)
        terms = _matched_terms(r['preview'])
        is_anchor = str(r['record_id']) == anchor['id']
        if not terms and not is_anchor:
            continue
        r['themes'] = terms
        r['is_anchor'] = is_anchor
        # Rank direct source quotations, but retain sufficiently many records
        # from one application to avoid dropping a short exchange after row four.
        r['_score'] = (20 if is_anchor else 0) + len(terms) * 3 + min(len(r['preview']) // 80, 2)
        candidates.append(r)
    if not any(r['is_anchor'] for r in candidates):
        # A source index could omit the anchor from the normalized subset.
        return []
    selected, per_app, used = [], {}, set()
    for r in sorted(candidates, key=lambda x: (-x['_score'], x['timestamp_utc'], x['record_id'])):
        app = r['application']
        if r['record_id'] in used or (per_app.get(app, 0) >= 8 and not r['is_anchor']):
            continue
        selected.append({k: v for k, v in r.items() if k != '_score'})
        used.add(r['record_id'])
        per_app[app] = per_app.get(app, 0) + 1
        if len(selected) >= max_messages:
            break
    return sorted(selected, key=lambda r: (r['timestamp_utc'], r['record_id']))


def chronological_case_events(stories: list[dict], messages: list[dict]) -> list[dict]:
    """UTC-ordered *recorded observations*, never an invented conversation.

    A message's source type is explicitly retained. The file entry groups
    matching metadata rows and never calls them confirmed downloads.
    """
    from .data import safe_preview
    events = []
    ids = set()
    for m in messages:
        ident = str(m.get('record_id') or '')
        timestamp = str(m.get('timestamp_utc') or '')
        if not ident or not timestamp or ident in ids:
            continue
        ids.add(ident)
        app = str(m.get('application') or 'Unknown application')
        events.append({
            'kind': 'message', 'time': timestamp,
            'time_label': _timestamp(timestamp),
            'label': f'{app} message record',
            'quote': safe_preview(m.get('preview'), 370),
            'source': str(m.get('source_export') or 'Unknown export'),
            'source_row': m.get('source_row'), 'record_id': ident,
            'application': app,
        })
    for story in stories:
        if story.get('kind') != 'message_file' or not story.get('peers'):
            continue
        peers = [p for p in story['peers'] if p.get('time') and p.get('id')]
        if not peers: continue
        peers.sort(key=lambda p: (p['time'], p['id']))
        filenames = []
        for p in peers:
            name = safe_preview(p.get('preview'), 90)
            if name and name not in filenames: filenames.append(name)
        first, last = peers[0], peers[-1]
        message_id = story.get('message', {}).get('id', '')
        description = (
            f"{len(peers)} separately indexed file/download metadata row(s) contain exact URLs "
            "also recorded in the message cited above."
        )
        if filenames: description += ' Associated filenames: ' + ', '.join(filenames[:5]) + '.'
        if first['time'] != last['time']:
            description += f" Recorded between {_timestamp(first['time'])} and {_timestamp(last['time'])}."
        events.append({
            'kind': 'file_metadata', 'time': first['time'],
            'time_label': _timestamp(first['time']),
            'label': 'File records containing matching links',
            'quote': description,
            'source': str(first.get('export') or 'File metadata'),
            'source_row': None, 'record_id': str(first['id']),
            'application': 'Android Shared Storage',
            'source_record_ids': [p['id'] for p in peers],
            'matched_message_id': message_id,
        })
    return sorted(events, key=lambda r: (r['time'], 0 if r['kind'] == 'message' else 1, r['record_id']))


def possible_account(stories: list[dict], messages: list[dict]) -> dict:
    """Explain the *recorded* pattern, not a criminal plot or shared authorship.

    This may summarize themes observed in messages, but never calls them a
    single proven conversation and never claims a file was downloaded.
    """
    if not stories or not messages:
        return {'supported': False, 'description':
                'The indexed records do not provide enough linked conversation context to describe a possible sequence of events.'}
    themes = []
    by_app = {}
    for msg in messages:
        app = str(msg.get('application') or 'Unspecified app')
        by_app.setdefault(app, [])
        for term in msg.get('themes', []):
            if term not in themes: themes.append(term)
            if term not in by_app[app]: by_app[app].append(term)
    if not themes:
        return {'supported': False, 'description':
                'The shared links are documented, but there is not enough message content to propose a coherent account.'}
    def natural(xs):
        return xs[0] if len(xs) == 1 else (', '.join(xs[:-1]) + ' and ' + xs[-1])
    times = sorted(str(m.get('timestamp_utc') or '') for m in messages if m.get('timestamp_utc'))
    first_last = (f'From {_timestamp(times[0])} to {_timestamp(times[-1])}, ' if times else '')
    app_sentences = [
        f'{app} message records mention {natural(labels)}'
        for app, labels in sorted(by_app.items()) if labels
    ]
    observation = (first_last + '; separately, '.join(app_sentences) + '. ') if app_sentences else ''
    # Where multiple source records contain the words themselves, prefer a
    # case-specific and plain-language summary over a keyword list. This is
    # a limited template of *what records say*, not AI plot generation.
    from collections import defaultdict
    quoted = defaultdict(list)
    for m in messages:
        quoted[str(m.get('application') or '')].append(str(m.get('preview') or '').lower())
    discord, snapchat = quoted.get('Discord', []), quoted.get('Snapchat', [])
    if (len(messages) >= 5 and discord and snapchat and
            any('bag' in t and ('picture' in t or 'photo' in t) for t in discord) and
            any('weapon' in t or 'handgun' in t or 'rifle' in t for t in snapchat)):
        first_date = times[0][:10] if times else 'the recorded day'
        disc_parts = ['refer to pictures described as being from inside a bag']
        if any('rifle' in text for text in discord):
            disc_parts.append('mention a rifle')
        if any('car' in text and ('photo' in text or 'picture' in text) for text in discord):
            disc_parts.append('refer to a car photograph')
        if any('place' in text or 'location' in text for text in discord):
            disc_parts.append('include a question about a place')
        if any('downloaded' in text and ('photo' in text or 'picture' in text) for text in discord):
            disc_parts.append('contain a statement claiming that photographs were downloaded and saved')
        if any('handgun' in text and ('copy' in text or 'keep' in text) for text in discord):
            disc_parts.append('refer to keeping a copy of a handgun picture')
        snap_parts = []
        if any('weapon' in text or 'rifle' in text or 'handgun' in text for text in snapchat):
            snap_parts.append('weapon photographs')
        if any('saved' in text or 'copy' in text for text in snapchat):
            snap_parts.append('saved photographs or copies')
        if any('car' in text and 'location' in text for text in snapchat):
            snap_parts.append('a possible car/location connection')
        observation = (f'On {first_date}, Discord cached-message records ' + natural(disc_parts) + '. '
                       + ('A separate Snapchat export mentions ' + natural(snap_parts) + '. '
                          if snap_parts else ''))
    file_match = next((s for s in stories if s.get('kind') == 'message_file'), None)
    if file_match:
        match = (f"The message/file comparison identifies exact matching URL values in "
                 f"{file_match.get('peer_count', len(file_match.get('peers', [])))} "
                 'file/download metadata row(s); this does not independently establish a transfer. ')
    else:
        match = 'The source records may describe related activity, but their purpose is unknown. '
    meaning = ('A possible explanation is that photographs and copies of media were being discussed or preserved.'
               if 'photographs' in themes or 'saved copies' in themes else
               'The context of these statements is not independently established.')
    boundary = (' This is not a confirmed sequence across applications: the records do not prove a shared conversation, '
                'identify participants, establish that any displayed image is the same file mentioned in a message, '
                'or establish that the conversations concern the same event.')
    return {'supported': True, 'description': observation + match + meaning + boundary,
            'observed_summary': observation.strip(), 'metadata_summary': match.strip(),
            'assessment': meaning, 'limitations': boundary.strip(),
            'applications': sorted(by_app), 'themes': themes,
            'source_ids': [m['record_id'] for m in messages]}
