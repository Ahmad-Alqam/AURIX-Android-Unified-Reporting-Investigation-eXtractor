"""CLI: python -m reporting generate --run-dir ... (writes under run-*/reporting)."""
from __future__ import annotations
import argparse
import json
from .generator import generate_reports, verify_report_package, ReportError


def main(argv=None) -> int:
    parser=argparse.ArgumentParser(description='AURIX: locally generate technical and non-technical forensic reports')
    sub=parser.add_subparsers(dest='action',required=True)
    gen=sub.add_parser('generate')
    gen.add_argument('--run-dir',required=True,help='Existing verified AURIX run-*/ directory')
    gen.add_argument('--output-dir',help='Optional: default is <run-dir>/reporting (derived outputs)')
    gen.add_argument('--format',choices=('html','pdf','both'),default='both')
    test=sub.add_parser('verify')
    test.add_argument('--report-dir',required=True,help='Generated report-*/ directory')
    args=parser.parse_args(argv)
    try:
        result=(generate_reports(args.run_dir,args.output_dir,fmt=args.format)
                if args.action=='generate' else verify_report_package(args.report_dir))
        print(json.dumps(result,indent=2,ensure_ascii=True,sort_keys=True))
        return 0
    except ReportError as exc:
        print('AURIX reporting error: '+str(exc))
        return 1

if __name__=='__main__':
    raise SystemExit(main())
