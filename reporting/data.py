"""Read-only, bounded, verifiable data snapshot for both AURIX reports.

No cloud calls. Original evidence, timeline, AI outputs, and investigation index
are never written to. Reports are derived *interpretations* with source links.
"""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit, urlunsplit

from investigation.pipeline import verify
from investigation.evidence_search import stats, findings, media_groups, _open
from investigation.timeline_views import timeline_audit
from investigation.evidence_index import InvestigationError, file_sha256

from . import insights
from .evidence_first import evidence_stories, evidence_overview, contextual_messages, possible_account, chronological_case_events

MAX_PREVIEW = 190
SENSITIVE_RX = re.compile(r"(?i)(\b(?:api[_-]?key|password|secret|access[_-]?token|authorization)\s*[:=]\s*)\S+")
TOKEN_RX = re.compile(r"(?i)\b(?:AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|sk-[A-Za-z0-9_-]{20,})\b")
URL_RX = re.compile(r"https?://[^\s<>\"']+", re.I)


def safe_preview(value: str | None, limit: int=MAX_PREVIEW) -> str:
    """Minimize accidental signed-URL or credential exposure, retaining context."""
    value = str(value or "").replace("\x00", "")
    value = " ".join(value.split())
    def clean_url(match):
        raw = match.group(0)
        try:
            bits = urlsplit(raw)
            host = bits.hostname or ""
            if not host: return "[URL]"
            port = f":{bits.port}" if bits.port else ""
            return urlunsplit((bits.scheme, host + port, bits.path[:110], "", ""))
        except (ValueError, OverflowError):
            return "[URL]"
    value = URL_RX.sub(clean_url, value)
    value = SENSITIVE_RX.sub(r"\1[REDACTED]", value)
    value = TOKEN_RX.sub("[REDACTED_KEY]", value)
    return value[:limit] + ("…" if len(value) > limit else "")


def _read_json_if_exists(path: Path) -> dict:
    if not path.is_file() or path.is_symlink(): return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj,dict) else {}
    except (OSError, ValueError):
        return {}


def _table(con, sql: str, args: tuple=()) -> list[dict]:
    return [dict(r) for r in con.execute(sql,args)]


def _read_saved_ai(run: Path) -> list[dict]:
    # Reuse AURIX's own current-vs-stale logic rather than guessing at hash keys.
    from investigation.ai_investigation import saved_insights
    outputs=[]
    for doc in saved_insights(run, 100):
        outputs.append({
            'analysis_id': str(doc.get('analysis_id') or 'unknown')[:72],
            'mode': str(doc.get('mode') or 'unknown')[:32],
            'generated_at_utc': str(doc.get('generated_at_utc') or '')[:48],
            'selected_records': doc.get('selected_records'),
            'index_status': doc.get('index_status') or 'unverified',
            'note': 'Stored AI interpretation; inspect source associations before relying on conclusions',
        })
    return outputs


def _pick_events(con, *, filter_sql: str, count: int, preview_limit: int=140) -> list[dict]:
    """Deterministic broad chronological sample: early/middle/recent, not full history."""
    n=con.execute(f'SELECT COUNT(*) FROM artifacts a WHERE {filter_sql}').fetchone()[0]
    if not n: return []
    # Avoid fetching tens of thousands of browser rows into memory.
    targets = list(range(n)) if n<=count else sorted({round(i*(n-1)/(count-1)) for i in range(count)})
    sql=(f'SELECT a.record_id,a.timestamp_utc,a.application,a.event_type,a.category,'
         f'a.source_export,a.source_row,a.preview,a.source_context FROM artifacts a '
         f'WHERE {filter_sql} ORDER BY a.timestamp_utc,a.record_id LIMIT 1 OFFSET ?')
    items=[]
    for t in targets:
        row=con.execute(sql,(t,)).fetchone()
        if row:
            record=dict(row)
            record['preview']=safe_preview(record.get('preview'), preview_limit)
            record['source_context']=safe_preview(record.get('source_context'), 165)
            items.append(record)
    return items


def _brief_cards(items: list[dict]) -> list[dict]:
    """Select diverse leads; avoid five near-identical URL matches dominating a brief."""
    used=Counter()
    cards=[]
    for f in items:
        kind=str(f.get('kind') or '')
        if used[kind] >= 2 or len(cards) >= 7:
            continue
        if kind == 'communication_media_link':
            title='Possible connection between a message and stored files'
            explanation=('A cached message record and a file/download record include a matching web link. '
                         'A match can help investigators retrace events, but does not show who downloaded the file or why.')
        elif kind == 'communication_browsing_link':
            title='A message and a browser visit contain the same exact URL'
            explanation=('A communication record and an independently attributed browser-history row share the same '
                         'URL within 24 hours. The match does not establish who used the browser, opened the link, or why.')
        elif kind == 'cross_app_link':
            title='A link appears in records from different applications'
            explanation=('Two application records contain the same link. This suggests a technical connection, '
                         'not proof that either application caused an action.')
        elif kind == 'ai_media_indicator':
            raw=str(f.get('title') or 'image')
            m=re.search(r'AI media indicator:\s*([^()]+)',raw,re.I)
            label=m.group(1).strip() if m else 'an object'
            title='Image selected for closer inspection: '+label
            explanation=('An AI model suggested this visual category in an indexed image. '
                         'The prediction has not been independently verified and may refer to a drawing or screenshot.')
        else:
            title='Another record selected for investigation'
            explanation=('A rule identified a relationship worth reviewing. The context and meaning are not yet established.')
        cards.append({'title':title, 'explanation':explanation, 'kind':kind,
                      'is_ai_generated':int(bool(f.get('is_ai_generated')))})
        used[kind]+=1
    return cards



def _communication_evidence(con, *, count_per_app: int = 4, app_limit: int = 3) -> list[dict]:
    """Recent source-linked message records for the report's front section.

    Unlike chronology sampling, these are the most recent recovered *message*
    records per application, not unrelated browser and telemetry events.
    Sources are retained; date filters exclude future metadata, and every
    preview is minimized before presentation.
    """
    now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    apps = con.execute("""
        SELECT application, MAX(timestamp_utc) AS latest
        FROM artifacts
        WHERE source_type='normalized' AND category='communications'
          AND (event_type LIKE '%message%' OR event_type LIKE '%chat%')
          AND timestamp_utc IS NOT NULL AND timestamp_utc <= ?
          AND preview IS NOT NULL AND LENGTH(TRIM(preview)) >= 8
        GROUP BY application ORDER BY latest DESC, application LIMIT ?
    """, (now, app_limit)).fetchall()
    chosen = []
    for app in apps:
        rows = con.execute("""
            SELECT record_id,application,event_type,preview,timestamp_utc,
                   source_export,source_row
            FROM artifacts
            WHERE source_type='normalized' AND category='communications'
              AND application=? AND (event_type LIKE '%message%' OR event_type LIKE '%chat%')
              AND timestamp_utc IS NOT NULL AND timestamp_utc <= ?
              AND preview IS NOT NULL AND LENGTH(TRIM(preview)) >= 8
            ORDER BY timestamp_utc DESC,record_id LIMIT ?
        """, (app['application'],now,count_per_app)).fetchall()
        for row in rows:
            rec=dict(row)
            rec['preview']=safe_preview(rec.get('preview'),200)
            chosen.append(rec)
    return sorted(chosen, key=lambda v:(v['application'].lower(),v['timestamp_utc']), reverse=True)


def _evidence_conclusions(communications: list[dict], correlations: list[dict],
                          ai_indicators: list[dict], image_info: dict) -> list[dict]:
    """Source-backed observations only. No inferred authorship, causality or intent."""
    from datetime import datetime
    out = []

    def _unique_record_ids(rows: list[dict], limit: int = 6) -> list[str]:
        ids = []
        for row in rows:
            for key in ('left_record_id', 'right_record_id'):
                value = row.get(key)
                if value and value not in ids:
                    ids.append(value)
        return ids[:limit]

    def _seconds_apart(row: dict) -> int | None:
        try:
            left = datetime.fromisoformat(row['left_time'].replace('Z', '+00:00'))
            right = datetime.fromisoformat(row['right_time'].replace('Z', '+00:00'))
            return round(abs((left - right).total_seconds()))
        except (KeyError, ValueError, TypeError, AttributeError):
            return None

    if communications:
        apps = sorted({r['application'] for r in communications})
        out.append({'heading': 'Recovered communication records',
                    'statement': (f"Timestamped message artifacts from {', '.join(apps)} are present in the "
                                  "investigation index. The excerpts below identify their original export and row. "
                                  "A cached API message does not prove that it was sent, read or authored on this phone."),
                    'source_ids': [r['record_id'] for r in communications[:6]], 'basis': 'source-record'})

    downloads = [r for r in correlations if r.get('rule_id') == 'message_download_url_v1']
    if downloads:
        filenames = sorted({str(r.get('right_preview') or '').strip() for r in downloads
                            if r.get('right_preview')})
        deltas = [v for r in downloads if (v := _seconds_apart(r)) is not None]
        span = (f"; recorded timestamps {min(deltas)}–{max(deltas)} seconds apart" if len(deltas) > 1
                else (f"; recorded timestamps {deltas[0]} seconds apart" if deltas else ""))
        one = downloads[0]
        names = ', '.join(filenames[:4])
        statement = (f"{len(downloads)} exact-URL match{'es' if len(downloads) != 1 else ''} link a {one['left_application']} message artifact "
                     f"({one['left_source']}) to file/download metadata ({one['right_source']})"
                     + (f", including {names}" if names else "") + span + ". "
                     f" Example recorded UTC fields: {one.get('left_time','')[:19]} and "
                     f"{one.get('right_time','')[:19]}. "
                     "A matching URL and nearby times do not establish transfer, download initiation or authorship.")
        out.append({'heading': 'Message and download metadata share exact URLs', 'statement': statement,
                    'source_ids': _unique_record_ids(downloads), 'basis': 'exact-identifier'})

    # Browser URL equality remains a relationship for forensic search, not
    # a report conclusion without independently documented case relevance.

    if ai_indicators:
        categories = sorted({str(x['label']) for x in ai_indicators if x.get('label')})
        out.append({'heading': 'Visual-media observations',
                    'statement': 'The image service recorded possible categories: ' + ', '.join(categories[:9]) +
                                 '. These are unverified model labels, not confirmations of real-world objects.',
                    'source_ids': [], 'basis': 'image-classification'})
    if image_info.get('status') == 'paused_api_error':
        out.append({'heading': 'External API coverage limit',
                    'statement': f"The image service paused due to an API limitation after "
                                 f"{image_info.get('processed') or 0} of {image_info.get('candidates') or 0} "
                                 "candidate images. Saved results remain available; unprocessed images have no "
                                 "classification result.",
                    'source_ids': [], 'basis': 'processing-status'})
    return out


def snapshot(run_dir: str | Path) -> dict:
    run=Path(run_dir).expanduser().resolve()
    if run.name[:4] != 'run-' or not run.is_dir() or run.is_symlink():
        raise InvestigationError('Select an existing, ordinary run-*/ case directory')
    verification=verify(run)
    if verification.get('sqlite_integrity') != 'ok':
        raise InvestigationError('Cannot report on an unverified SQLite index')
    overview=stats(run)
    audit=timeline_audit(run)
    summary=_read_json_if_exists(run/'investigation'/'investigation_summary.json')
    image=_read_json_if_exists(run/'image-auto-gemini-status.json')
    manifest=_read_json_if_exists(run/'manifest.json')
    norm=_read_json_if_exists(run/'normalized'/'normalization_summary.json')
    issues=[]
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        # Queries are entirely static and scoped to the verified read-only index.
        applications=_table(con,'SELECT application,COUNT(*) count FROM artifacts GROUP BY application ORDER BY count DESC,application LIMIT 40')
        exports=_table(con,'SELECT source_export,COUNT(*) count FROM artifacts WHERE source_type=\'normalized\' GROUP BY source_export ORDER BY count DESC,source_export LIMIT 45')
        categories=_table(con,'SELECT category,COUNT(*) count FROM artifacts GROUP BY category ORDER BY count DESC,category LIMIT 35')
        timestamp_status=_table(con,"SELECT timestamp_status,COUNT(*) count FROM artifacts WHERE source_type='normalized' GROUP BY timestamp_status ORDER BY count DESC")
        issue_rows=_table(con,'SELECT * FROM media_classification_issues LIMIT 100')
        for obj in issue_rows:
            issues.append({k: safe_preview(v,110) if isinstance(v,str) and k not in ('record_id',) else v for k,v in obj.items()})
        correlations=_table(con,"""SELECT r.relationship_id,r.rule_id,r.shared_kind,r.shared_value,r.strength,r.explanation,
          r.left_record_id,r.right_record_id,l.application left_application,rh.application right_application,
          l.timestamp_utc left_time,rh.timestamp_utc right_time,l.preview left_preview,rh.preview right_preview,
          l.source_export left_source,rh.source_export right_source,
          l.source_row left_source_row,rh.source_row right_source_row
          FROM relationships r JOIN artifacts l ON l.record_id=r.left_record_id
          JOIN artifacts rh ON rh.record_id=r.right_record_id
          ORDER BY CASE r.rule_id WHEN 'message_download_url_v1' THEN 0
                  WHEN 'message_browser_exact_url_v1' THEN 1
                  WHEN 'cross_application_exact_url_v2' THEN 2 ELSE 3 END,
                r.relationship_id LIMIT 120""")
        for c in correlations:
            # Raw shared URL values may include private tokens or query strings.
            # Keep only an opaque fingerprint for grouping; never export the URL.
            import hashlib
            c['shared_value_digest'] = hashlib.sha256(str(c.pop('shared_value', '')).encode('utf-8')).hexdigest()[:24]
            c['left_preview']=safe_preview(c['left_preview'],100)
            c['right_preview']=safe_preview(c['right_preview'],100)
            c['explanation']=safe_preview(c['explanation'],180)
        highlights=_pick_events(con,filter_sql="a.investigator_timeline=1 AND a.timeline_priority='high' AND a.timestamp_utc IS NOT NULL",count=110)
        investigator=_pick_events(con,filter_sql="a.investigator_timeline=1 AND a.timestamp_utc IS NOT NULL",count=75)
        example_sources=_table(con,"""SELECT record_id,application,category,source_export,source_row,
          timestamp_utc,source_export_sha256,source_artifact_hint,source_artifact_verified,source_context
          FROM artifacts WHERE investigator_timeline=1 AND timeline_priority='high'
          ORDER BY timestamp_utc DESC,record_id LIMIT 75""")
        for r in example_sources:
            r['source_context']=safe_preview(r['source_context'],125)
            r['source_artifact_hint']=safe_preview(r['source_artifact_hint'],100)
        rel_summary=insights.relationship_groups(con)
        # Routine cross-application and message/browser URLs are preserved in
        # the complete relationship CSV, but not elevated in the dossier's
        # curated relationship examples or linked chronology.
        routine_url_rules={'cross_application_exact_url_v2',
                           'message_browser_exact_url_v1'}
        rel_summary['groups']=[g for g in rel_summary['groups']
                               if g.get('rule_id') not in routine_url_rules]
        rel_summary['hidden_groups']=max(0, rel_summary['total_groups'] - len(rel_summary['groups']))
        for g in rel_summary['groups']:
            for side in ('left_preview','right_preview'):
                g['example'][side]=safe_preview(g['example'].get(side),72)
        activity=insights.activity_series(con)
        span=insights.time_span(con)
        temporal=insights.temporal_audit(con,as_of_utc=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'))
        communication_evidence=_communication_evidence(con)
        story_groups=evidence_stories(correlations)
        context_messages=contextual_messages(con, story_groups)
        # Technical excerpts follow the source-linked case chronology when it
        # exists; avoid unrelated "most recent message" samples such as casual
        # conversation. No source or indexed record is discarded.
        if context_messages:
            communication_evidence = [{k:v for k,v in item.items()
                                       if k in ('record_id','application','event_type','preview',
                                                'timestamp_utc','source_export','source_row')}
                                      for item in context_messages]
        story_account=possible_account(story_groups, context_messages)
        case_sequence=chronological_case_events(story_groups, context_messages)
    raw_findings=findings(run,limit=200)
    for f in raw_findings:
        for key in ('title','explanation'):
            f[key]=safe_preview(f.get(key),260)
    all_evidence={str(e) for f in raw_findings for e in (f.get('evidence_ids') or [])}
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        finding_apps=insights.record_applications(con,all_evidence)
    finding_groups=insights.group_findings(raw_findings,finding_apps)
    # Present events directly cited by findings / documented file matches, not
    # arbitrary SHA/path duplicates or routine browser associations. Complete
    # relationship rows remain available in the CSV annex.
    linked_ids={e for g in finding_groups for e in g['evidence_ids']}
    for story in story_groups:
        if story.get('kind') == 'message_file':
            linked_ids.update(story.get('record_ids') or [])
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        linked=insights.linked_events(con,linked_ids,limit=14)
    for e in linked:
        e['preview']=safe_preview(e.get('preview'),140)
        e['source_context']=safe_preview(e.get('source_context'),165)
    chronology=insights.curate_chronology(linked,highlights,spread=0)
    img_candidates=image.get('image_candidates')
    img_processed=image.get('processed_records')
    if not isinstance(img_candidates,int) or img_candidates < 0: img_candidates=None
    if not isinstance(img_processed,int) or img_processed < 0: img_processed=None
    coverage=(round(img_processed/img_candidates*100,1) if img_candidates and img_processed is not None else None)
    files=[('Investigation SQLite index',run/'investigation'/'investigation.db'),
           ('Normalized records',run/'normalized'/'forensic_records.jsonl'),
           ('Timeline events',run/'timeline'/'timeline_events.jsonl'),
           ('Gemini image findings',run/'image-auto-gemini'/'findings.jsonl'),
           ('Correlations',run/'investigation'/'correlations.jsonl'),
           ('Discovery findings',run/'investigation'/'findings.jsonl')]
    provenance=[{'label':label,'relative_path':str(path.relative_to(run)).replace('\\','/'),
                 'sha256':file_sha256(path),'bytes':path.stat().st_size}
                for label,path in files if path.is_file() and not path.is_symlink()]
    saved_ai=_read_saved_ai(run)
    acquisition={
          'recorded_at_utc':str(manifest.get('recorded_at_utc') or 'Not recorded'),
          'acquisition_scope':str(manifest.get('acquisition_scope') or 'Not specified'),
          'scan_status':str(manifest.get('scan_status') or 'Not specified'),
          'integrity_scope':str(manifest.get('integrity_scope') or 'Not specified'),
          'device_info_status':str(manifest.get('device_info_status') or 'Not specified'),
          'candidate_records':len(manifest.get('records',[])) if isinstance(manifest.get('records'),list) else None,
          'warnings':len(manifest.get('warnings',[])) if isinstance(manifest.get('warnings'),list) else None,
          'warning_details':[safe_preview(v,240) for v in manifest.get('warnings',[])[:25]] if isinstance(manifest.get('warnings'),list) else [],
          'collection_details':manifest.get('scan_details') if isinstance(manifest.get('scan_details'),dict) else {},
          'failed_candidates':[{'source_path':safe_preview(r.get('source_path'),155),
                                'reason':safe_preview(r.get('reason'),65),
                                'failure_detail':safe_preview(r.get('failure_detail'),155)}
                               for r in (manifest.get('records') or [])
                               if isinstance(r,dict) and r.get('status')=='failed'][:25]
                           if isinstance(manifest.get('records'),list) else [],
          'integrity_details':{
             'matched':(manifest.get('post_analysis_integrity') or {}).get('matched'),
             'changed_or_unavailable':(manifest.get('post_analysis_integrity') or {}).get('changed_or_unavailable'),
             'uncovered_candidate_records':(manifest.get('post_analysis_integrity') or {}).get('uncovered_candidate_records'),
          } if isinstance(manifest.get('post_analysis_integrity'),dict) else {},
          'analysis_status':str((manifest.get('analysis') or {}).get('status') or 'Not specified') if isinstance(manifest.get('analysis'),dict) else 'Not specified',
          'aleapp_version':str((manifest.get('analysis') or {}).get('tool_version') or 'Not specified') if isinstance(manifest.get('analysis'),dict) else 'Not specified',
          'post_integrity_status':str((manifest.get('post_analysis_integrity') or {}).get('status') or 'Not specified') if isinstance(manifest.get('post_analysis_integrity'),dict) else 'Not specified',
    }
    image_info={'status':str(image.get('status') or 'not recorded'),
               'candidates':img_candidates,'processed':img_processed,
               'remaining':image.get('remaining_records'),
               'coverage_pct':coverage,
               'model':str(image.get('model') or 'not recorded'),
               'verified_accuracy':image.get('verified_accuracy') is True}
    focus={
      'technical_records':len(highlights),
      'investigator_records':len(investigator),
      'correlation_rows':len(correlations),
      'source_samples':len(example_sources),
    }
    return {
      'product':'AURIX', 'report_version':'2.2', 'case_id':str(overview.get('case_id') or run.parent.name),
      'run_id':str(overview.get('run_id') or run.name),
      'schema_version':overview.get('schema_version'),
      'generated_utc':datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
      'source_type':str(manifest.get('source_type') or 'not specified'),
      'manifest_present':bool(manifest),
      'acquisition':acquisition,
      'acquisition_assessment':insights.acquisition_assessment(acquisition),
      'verification':verification,'overview':overview,'timeline_audit':audit,
      'findings':raw_findings,'brief_findings':_brief_cards(raw_findings),'applications':applications,'exports':exports,
      'communication_evidence':communication_evidence,
      'evidence_stories':story_groups,
      'evidence_story_summary':evidence_overview(story_groups),
      'story_messages':context_messages,
      'case_sequence':case_sequence,
      'possible_account':story_account,
      'evidence_conclusions':_evidence_conclusions(communication_evidence,correlations,
                                      insights.ai_indicator_table(finding_groups),image_info),
      'message_download_examples':[r for r in correlations if r.get('rule_id')=='message_download_url_v1'][:5],
      'message_browser_examples':[],  # retained in full relationships CSV, not promoted into dossier
      'findings_shown':len(raw_findings),
      'findings_omitted':max(0,int(overview.get('findings') or 0)-len(raw_findings)),
      'categories':categories,'timestamp_status':timestamp_status,
      'image':image_info,
      'correlations':correlations,'highlight_events':highlights,
      'investigator_events':investigator,'source_samples':example_sources,
      'media_issues':issues,'provenance':provenance,'saved_ai':saved_ai,
      'normalization_summary':{'records_normalized':norm.get('records_normalized'),
         'records_rejected':norm.get('records_rejected')},
      'sample_sizes':focus,
      'cover_chips':insights.cover_chips(verification=verification,acquisition=acquisition,image=image_info),
      'chart_data':insights.chart_inputs(categories=categories,applications=applications,
                                         timestamp_status=timestamp_status,rel_summary=rel_summary),
      'finding_groups':finding_groups,
      'lead_counts':insights.lead_counts(finding_groups),
      'ai_indicators':insights.ai_indicator_table(finding_groups),
      'rel_summary':rel_summary,
      'activity':activity,
      'time_span':span,'temporal_audit':temporal,
      'chronology':chronology,
      'attention':insights.attention_items(acquisition=acquisition,image=image_info,
                                           timestamp_status=timestamp_status,media_issues=issues,saved_ai=saved_ai)
                   + ([{'level':'warn','title':'Timestamp outliers require source verification',
                        'text':f"{temporal['count']:,} indexed UTC time field(s) are in the epoch/legacy or future range. These may be file metadata, scheduled values or sentinels, not user activity. See the technical temporal audit."}] if temporal['count'] else []),
      'observations':insights.key_observations(overview=overview,audit=audit,groups=finding_groups,
                                               rels=rel_summary,span=span,image=image_info),
      'limits':[
        'Investigative findings are rule-generated leads, not determinations of intent, guilt, ownership or criminal conduct.',
        'Gemini labels are unverified model interpretations and do not prove a physical object was present.',
        'Correlations show matching identifiers, not causality. Cached messages do not prove author, sender, reader or download initiator.',
        'Unrecognized, missing and timezone-uncertain timestamps are not assumed to be UTC.',
        'A source field parsed as UTC can be file metadata, a scheduled date, an epoch sentinel or a device-clock anomaly; it is not necessarily a user action.',
        'Timeline tables in the PDF are bounded representative samples; the complete verified index remains separately searchable.',
        'Saved AI narratives can become stale after index rebuilds; they are never treated as source evidence.',
        'Reporting does not establish that deleted content was recovered unless explicit recovered artifacts support it.',
      ],
      'generation_note':'Generated locally from a verified, read-only investigation index; no cloud call or ALEAPP rerun.',
    }
