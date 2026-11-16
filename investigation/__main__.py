"""AURIX evidence search + explicit opt-in Gemini contextual investigation."""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
import sys

from .evidence_index import InvestigationError
from .pipeline import build,verify
from .evidence_search import search,show,related,findings,stats,media_groups
from .ai_investigation import analyze,preflight,saved_insights,verify_ai
from .timeline_views import timeline_events,timeline_audit
from .quality_audit import quality_audit


def _print(obj):
    print(json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True))


def main(argv=None)->int:
    p=argparse.ArgumentParser(description="AURIX: local, source-linked evidence search and discovery")
    sub=p.add_subparsers(dest="command",required=True)
    for name in ("build","verify","search","show","related","discover","groups","stats",
                 "ai-preflight","ai-ask","ai-discover","ai-results","ai-verify",
                 "timeline","timeline-audit","quality-audit"):
        sp=sub.add_parser(name)
        sp.add_argument("--run-dir",required=True,help="Existing AURIX run-*/ directory")
        if name=="build":sp.add_argument("--indicators-file",help="Optional JSON {terms: [...]}")
        if name in ("ai-ask","ai-discover"):
            sp.add_argument("--authorize-text-upload",action="store_true",
                            help="Explicit consent to send selected case excerpts to Gemini")
            sp.add_argument("--max-records",type=int,default=60,
                            help="Maximum indexed evidence records included in one cloud request (5..100)")
            sp.add_argument("--max-leads",type=int,default=12)
            sp.add_argument("--app",help="Optional application filter (e.g. Discord)")
        if name=="ai-ask":sp.add_argument("--question",required=True)
        if name=="ai-discover":sp.add_argument("--query",help="Optional investigator-defined topic for targeted AI discovery")
        if name=="ai-results":sp.add_argument("--limit",type=int,default=20)
        if name=="ai-verify":sp.add_argument("--allow-stale",action="store_true",
            help="Report older AI analyses as stale after rebuilding; never count them as current")
        if name=="timeline":
            sp.add_argument("--view",choices=("review","focus","original","investigator","highlights","comprehensive"),default="review")
            sp.add_argument("--app",help="Exact application/source attribution")
            sp.add_argument("--from-utc",help="Inclusive UTC date or aware ISO datetime")
            sp.add_argument("--to-utc",help="Exclusive UTC date or aware ISO datetime")
            sp.add_argument("--limit",type=int,default=50)
            sp.add_argument("--include-copies",action="store_true",help="Show duplicated parser source observations")
            sp.add_argument("--descending",action="store_true")
        if name=="search":
            sp.add_argument("--query",help="Keyword(s) or phrase")
            sp.add_argument("--app",help="App/source, e.g. Discord")
            sp.add_argument("--category",help="Normalized category, e.g. discord")
            sp.add_argument("--source",choices=("normalized","gemini"))
            sp.add_argument("--entity-kind",choices=("url","email","phone","sha256","media_path"))
            sp.add_argument("--entity-value",help="Exact normalized identifier value")
            sp.add_argument("--from-utc",help="Inclusive ISO UTC or YYYY-MM-DD")
            sp.add_argument("--to-utc",help="Exclusive ISO UTC or YYYY-MM-DD")
            sp.add_argument("--only-timeline",action="store_true")
            sp.add_argument("--include-system",action="store_true",help="Also include acquisition and Magisk logs")
            sp.add_argument("--group-media",action="store_true",help="Group matches by full media path or SHA-256 while retaining source record IDs")
            sp.add_argument("--limit",type=int,default=20)
        if name in ("show","related"):
            sp.add_argument("--record-id",required=True)
        if name in ("related","discover","groups"):
            sp.add_argument("--limit",type=int,default=30)
        if name=="discover":
            sp.add_argument("--kind",help="Filter findings by their kind")
        if name=="groups":
            sp.add_argument("--kind",choices=("sha256","path"),default="sha256")
    args=p.parse_args(argv)
    try:
        run=Path(args.run_dir).expanduser().resolve()
        if args.command=="build":result=build(run,args.indicators_file)
        elif args.command=="verify":result=verify(run)
        elif args.command=="search":result=search(run,query=args.query,application=args.app,
            category=args.category,from_utc=args.from_utc,to_utc=args.to_utc,
            source_type=args.source,only_timeline=args.only_timeline,limit=args.limit,
            entity_kind=args.entity_kind,entity_value=args.entity_value,
            include_system=args.include_system,group_media=args.group_media)
        elif args.command=="show":result=show(run,args.record_id)
        elif args.command=="related":result=related(run,args.record_id,args.limit)
        elif args.command=="discover":result=findings(run,args.limit,kind=args.kind)
        elif args.command=="groups":result=media_groups(run,args.limit,args.kind)
        elif args.command=="ai-preflight":result=preflight(Path(__file__).resolve().parents[1])
        elif args.command=="ai-ask":result=analyze(run,mode="ask",question=args.question,
            application=args.app,max_records=args.max_records,max_leads=args.max_leads,
            authorize_text_upload=args.authorize_text_upload)
        elif args.command=="ai-discover":result=analyze(run,mode="discover",query=args.query,
            application=args.app,max_records=args.max_records,max_leads=args.max_leads,
            authorize_text_upload=args.authorize_text_upload)
        elif args.command=="ai-results":result=saved_insights(run,args.limit)
        elif args.command=="ai-verify":result=verify_ai(run,allow_stale=args.allow_stale)
        elif args.command=="timeline-audit":result=timeline_audit(run)
        elif args.command=="quality-audit":result=quality_audit(run)
        elif args.command=="timeline":result=timeline_events(run,view=args.view,application=args.app,
             from_utc=args.from_utc,to_utc=args.to_utc,limit=args.limit,
             include_copies=args.include_copies,ascending=not args.descending)
        else:result=stats(run)
        _print(result)
        return 0
    except (InvestigationError,sqlite3.DatabaseError,OSError,ValueError) as exc:
        print(f"Investigation error: {exc}",file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
