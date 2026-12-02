"""AURIX dual-edition forensic reporting.

Report packages live under run-*/reporting/ beside other derived outputs.
Acquired evidence, source exports, and investigation indexes are read-only.
No network requests are issued.
"""
from __future__ import annotations

import base64
import csv
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import uuid

from .data import snapshot, safe_preview
from .exhibits import build_verified_exhibits
from .media_index import build_media_index, render_media_index, NAME as MEDIA_INDEX_NAME
from investigation.evidence_index import InvestigationError, file_sha256
from investigation.evidence_search import _open
from investigation.pipeline import verify


class ReportError(Exception):
    pass


def _template_env():
    try:
        from jinja2 import Environment, FileSystemLoader
    except ImportError as exc:
        raise ReportError('Report HTML needs Jinja2: python -m pip install -r requirements.txt') from exc
    from . import charts, insights
    # autoescape must be ON for every template. select_autoescape(['html']) does NOT match
    # "*.html.j2" names, which silently left evidence text (file names, chat text, URLs from the
    # seized device) unescaped in the report HTML.
    env = Environment(loader=FileSystemLoader(str(Path(__file__).resolve().parent/'templates')),
                      autoescape=True, trim_blocks=True, lstrip_blocks=True)
    env.globals.update(hbar=charts.hbar, columns=charts.columns, stacked=charts.stacked, meter=charts.meter,
                       utc_parts=insights.utc_parts, human_month=insights.human_month,
                       kind_label=insights.kind_label)
    env.filters['short'] = insights.short_id
    env.filters['num'] = lambda v: '—' if v is None else (f'{v:,}' if isinstance(v, int) and not isinstance(v, bool) else v)
    env.filters['pretty'] = lambda v: str(v).replace('_', ' ')
    return env


def _safe_csv(value):
    s=safe_preview(value,800) if value is not None else ''
    # Prevent CSV formula execution when manually opened in a spreadsheet.
    if s.lstrip().startswith(('=', '+', '-', '@', '\t', '\r')):
        return "'"+s
    return s


def _write_csv(path: Path, header: list[str], rows):
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.writer(f)
        writer.writerow(header)
        for row in rows:
            writer.writerow([_safe_csv(row.get(h)) for h in header])


def _annex(run:Path,folder:Path) -> dict:
    counts={}
    with closing(sqlite3.connect((run/'investigation'/'investigation.db').as_uri()+'?mode=ro',uri=True)) as con:
        con.row_factory=sqlite3.Row
        # A complete Highlights export, unlike the sampled tables in PDF/HTML.
        name='AURIX_All_Highlights.csv'
        cols=['timestamp_utc','application','event_type','category','preview','source_export','source_row','record_id']
        rows=(dict(r) for r in con.execute("""SELECT timestamp_utc,application,event_type,category,preview,source_export,source_row,record_id
            FROM artifacts WHERE investigator_timeline=1 AND timeline_priority='high'
            ORDER BY timestamp_utc,record_id"""))
        _write_csv(folder/name,cols,rows)
        counts[name]=con.execute("SELECT COUNT(*) FROM artifacts WHERE investigator_timeline=1 AND timeline_priority='high'").fetchone()[0]
        name='AURIX_All_Relationships.csv'
        cols=['relationship_id','rule_id','shared_kind','strength','explanation','left_record_id','right_record_id']
        rows=(dict(r) for r in con.execute("""SELECT relationship_id,rule_id,shared_kind,strength,explanation,left_record_id,right_record_id
            FROM relationships ORDER BY relationship_id"""))
        _write_csv(folder/name,cols,rows)
        counts[name]=con.execute('SELECT COUNT(*) FROM relationships').fetchone()[0]
        name='AURIX_All_Finding_References.csv'
        cols=['finding_id','kind','strength','rule_id','title','explanation','evidence_ids_json']
        rows=(dict(r) for r in con.execute("""SELECT finding_id,kind,strength,rule_id,title,explanation,evidence_ids_json
            FROM findings ORDER BY finding_id"""))
        _write_csv(folder/name,cols,rows)
        counts[name]=con.execute('SELECT COUNT(*) FROM findings').fetchone()[0]
    return counts


def _hash_outputs(folder:Path, *, include_pdf:bool, dataset:dict, annex_counts:dict) -> dict:
    files=[]
    for p in sorted(folder.iterdir()):
        if p.is_file() and p.name!='AURIX_Report_Manifest.json':
            files.append({'name':p.name,'sha256':file_sha256(p),'bytes':p.stat().st_size})
    result={
        'report_kind':'AURIX_DUAL_REPORT_PACKAGE',
        'report_version':dataset['report_version'],
        'case_id':dataset['case_id'],'run_id':dataset['run_id'],
        'generated_utc':dataset['generated_utc'],
        'input_index_schema':dataset['schema_version'],
        'source_artifact_hashes':dataset['provenance'],
        'integrity_at_generation':dataset['verification'],
        'report_files':files,
        'annex_row_counts':annex_counts,
        'notes':['Reports are derived outputs, not a source evidence replacement',
                 'Selected report tables are bounded; the CSV annexes contain all Highlights, relationships and findings',
                 'PDFs/HTMLs contain potentially sensitive material; distribute only to authorized persons',
                 'No cloud API calls performed',
                 'Verified thumbnails, if any, are derived previews of source-hash-matching files',
                 'The media index links to original local case files; PDFs alone are not portable media packages'],
    }
    return result


def verify_report_package(report_dir:str|Path) -> dict:
    root=Path(report_dir).expanduser().resolve()
    manifest=root/'AURIX_Report_Manifest.json'
    if not manifest.is_file() or manifest.is_symlink():
        raise ReportError('Report manifest does not exist or is a symbolic link')
    data=json.loads(manifest.read_text(encoding='utf-8'))
    checked=0
    for entry in data.get('report_files',[]):
        name=entry.get('name','')
        p=root/name
        if not name or p.parent!=root or p.is_symlink() or not p.is_file() or file_sha256(p)!=entry['sha256']:
            raise ReportError('Report output missing, changed, or unsafe: '+str(name))
        checked+=1
    return {'status':'verified','report_files_checked':checked,'case_id':data.get('case_id'),
            'run_id':data.get('run_id'),'note':'Checks exported report files, not source evidence files.'}


def generate_reports(run_dir: str|Path, output_dir: str|Path|None=None, *, fmt:str='both') -> dict:
    if fmt not in ('both','html','pdf'):
        raise ReportError('Format must be html, pdf or both')
    run=Path(run_dir).expanduser().resolve()
    if not run.is_dir() or not run.name.startswith('run-'):
        raise ReportError('Select an existing run-*/ directory')
    # The only permitted location *inside* a source run is its reserved
    # derived-output directory, run-*/reporting/. All other paths remain
    # forbidden (including nested paths inside collected/ and investigation/).
    requested = Path(output_dir).expanduser() if output_dir is not None else run / 'reporting'
    if requested.is_symlink():
        raise ReportError('Invalid report output directory: symbolic link')
    output=requested.resolve()
    in_run = output==run or run in output.parents
    if in_run and output != run / 'reporting':
        raise ReportError('Output must be outside the source case run directory except run-*/reporting')
    if output.is_symlink() or (output.exists() and not output.is_dir()):
        raise ReportError('Invalid report output directory')
    try:
        data=snapshot(run)
        # Build only hash-verified, local image thumbnails; never infer an
        # exhibit from a filename or trust external URLs / model assertions.
        exhibits=build_verified_exhibits(run)
        data['image_exhibits']=[{k:v for k,v in e.items() if k!='data_uri'} for e in exhibits['items']]
        data['exhibit_summary']={k:v for k,v in exhibits.items() if k!='items'}
        from .evidence_first import varied_media
        allowed_labels = {str(row.get('label')) for row in data.get('ai_indicators', [])}
        featured_media = varied_media(exhibits['items'], allowed_labels=allowed_labels)
        # Full technical preview uses diverse categories rather than repeating
        # one source image in multiple locations. Original Gemini rows remain
        # in the unchanged evidence index and findings annex.
        technical_previews = varied_media(exhibits['items'], limit=6,
                                          allowed_labels=allowed_labels)
        data['brief_media_metadata'] = [{k:v for k,v in e.items() if k!='data_uri'}
                                        for e in featured_media]
        brief_media_previews = featured_media
        env=_template_env()
        css=(Path(__file__).resolve().parent/'assets'/'aurix_report.css').read_text(encoding='utf-8')
        logo_bytes=(Path(__file__).resolve().parent/'assets'/'aurix_logo.png').read_bytes()
        logo_data_uri='data:image/png;base64,'+base64.b64encode(logo_bytes).decode('ascii')
        logo_small_uri='data:image/png;base64,'+base64.b64encode(
            (Path(__file__).resolve().parent/'assets'/'aurix_logo_small.png').read_bytes()).decode('ascii')
        output.mkdir(parents=True, exist_ok=True)
        for value in (data['case_id'],data['run_id']):
            if value in ('','.', '..') or '/' in value or '\\' in value:
                raise ReportError('Invalid case or run identifier in investigation index')
        stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        dest=(output / ('report-'+stamp+'-'+uuid.uuid4().hex[:6]) if output==run/'reporting'
              else output / data['case_id'] / data['run_id'] / ('report-'+stamp+'-'+uuid.uuid4().hex[:6]))
        dest.mkdir(parents=True,exist_ok=False)
        # Generate to a staging directory to avoid treating interrupted output as complete.
        staging=dest/'.partial'
        staging.mkdir()
        try:
            media_index=build_media_index(run, dest)
            data['media_index']={k:v for k,v in media_index.items()
                                 if k not in ('entries','verified_sources')}
            # A stable absolute local URI is needed for Chromium's PDF link
            # annotation: a link to .partial/ would break after publication.
            # This navigation link is local, not portable to other devices.
            data['media_index']['href']= (dest / MEDIA_INDEX_NAME).as_uri()
            data['technical_report_link']=(dest/'AURIX_Technical_Forensic_Dossier.pdf').as_uri()
            data['annex_links']=[
                {'title':'Finding references', 'href':(dest/'AURIX_All_Finding_References.csv').as_uri()},
                {'title':'Evidence relationships', 'href':(dest/'AURIX_All_Relationships.csv').as_uri()},
                {'title':'Timeline highlights', 'href':(dest/'AURIX_All_Highlights.csv').as_uri()},
            ]
            (staging / MEDIA_INDEX_NAME).write_text(
                render_media_index(media_index,case_id=data['case_id'],run_id=data['run_id']),
                encoding='utf-8')
            docs={'AURIX_Technical_Forensic_Dossier': 'technical.html.j2',
                  'AURIX_Investigation_Case_Brief':'nontechnical.html.j2'}
            for name,template in docs.items():
                html=env.get_template(template).render(**data,css=css,logo_data_uri=logo_data_uri,
                                                      logo_small_uri=logo_small_uri,
                                                      image_exhibit_previews=technical_previews,
                                                      brief_media_previews=brief_media_previews)
                (staging/(name+'.html')).write_text(html,encoding='utf-8')
            if fmt in ('pdf','both'):
                from .pdf_renderer import render_pdf_from_html
                for name in docs:
                    try:
                        render_pdf_from_html(staging/(name+'.html'), staging/(name+'.pdf'))
                    except Exception as exc:
                        raise ReportError('PDF rendering failed: '+str(exc)[:240]+
                                          '. HTML-only fallback: --format html') from exc
            (staging/'AURIX_Report_Data.json').write_text(
                json.dumps(data,ensure_ascii=False,indent=2,sort_keys=True,default=str)+'\n',encoding='utf-8')
            annex_counts=_annex(run,staging)
            # Verify sources again in case an input changed while rendering.
            after=verify(run)
            if after != data['verification']:
                raise ReportError('Source index changed during report generation; reports discarded')
            for entry in data['provenance']:
                p=run/entry['relative_path']
                if not p.is_file() or file_sha256(p)!=entry['sha256']:
                    raise ReportError('Evidence changed during report generation; reports discarded')
            # The gallery links only to re-verified source files. Re-check at
            # publication so an image changing during printing cannot be
            # represented as verified evidence.
            from .media_index import _verified as _verified_media
            for p, digest, size in media_index['verified_sources']:
                if not _verified_media(p, digest, size):
                    raise ReportError('Collected image changed during report generation; reports discarded')
            for exhibit in data['image_exhibits']:
                p=run/exhibit['source_local_path']
                if p.is_symlink() or not p.is_file() or file_sha256(p)!=exhibit['source_sha256']:
                    raise ReportError('Image exhibit source changed during report generation; reports discarded')
            for p in list(staging.iterdir()):
                os.replace(p,dest/p.name)
            shutil.rmtree(staging)
            meta=_hash_outputs(dest,include_pdf=fmt!='html',dataset=data,annex_counts=annex_counts)
            (dest/'AURIX_Report_Manifest.json').write_text(
                json.dumps(meta,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf-8')
            verify_report_package(dest)
            return {'status':'completed','case_id':data['case_id'],'run_id':data['run_id'],
                    'output_directory':str(dest),'generated_files':[p.name for p in sorted(dest.iterdir())],
                    'report_manifest_verified':True,'source_files_modified':False,
                    'network_requests':0,'format':fmt}
        except Exception:
            shutil.rmtree(dest,ignore_errors=True)
            raise
    except (sqlite3.DatabaseError, OSError, ValueError, InvestigationError) as exc:
        raise ReportError(str(exc)) from exc
