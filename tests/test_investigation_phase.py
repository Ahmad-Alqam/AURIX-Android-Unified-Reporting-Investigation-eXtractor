"""Offline integration tests for investigator search, correlation, and provenance."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from investigation.entity_extractor import normalized_url,extract_entities
from investigation.pipeline import build,verify
from investigation.evidence_search import search,show,related,findings,stats
from investigation.evidence_index import InvestigationError


def _dump_json(path:Path,obj):
    path.write_text(json.dumps(obj),encoding="utf-8")


def _sha(p:Path)->str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _record(id,cat,src,body,stamp,*,actor=None,origin="event"):
    return {
        "record_id":id,"case_id":"CASE-TEST","run_id":"run-test",
        "category":cat,"event_type":"test_event","record_type":origin,
        "timestamp_utc":stamp,"timestamp_status":"parsed_utc" if stamp else "unknown_timezone",
        "actor":actor,"target":None,"source_export":src,
        "source_row":1,"source_export_sha256":"f"*64,
        "source_artifact_hint":None,"source_artifact_verified":False,
        "raw_data":{"Content":body},"attributes":{},
    }


class InvestigationPhaseTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.run=Path(self.temp.name)/"CASE-TEST"/"run-test"
        (self.run/"normalized").mkdir(parents=True)
        (self.run/"timeline").mkdir()
        (self.run/"image-auto-gemini").mkdir()
        self.records=[
            _record("discord-1","discord","Discord - Cached Messages.tsv",
                    "Please review https://example.org/notes?id=9", "2026-11-07T10:00:00Z",actor="Alice"),
            _record("chrome-1","chromium","Chrome - Web Visits.tsv",
                    "https://example.org/notes?id=9", "2026-11-07T10:03:00Z"),
            _record("sms-1","sms","SMS Messages.tsv",
                    "hello", "2026-11-07T11:00:00Z",actor="+962790123456"),
            _record("root-1","root_access","Magisk - Superuser Log.tsv",
                    "shell asked for root", "2026-11-07T10:01:00Z"),
            _record("other-1","discord","Discord - Metadata.tsv",
                    "Private note exists outside timeline",None,origin="observation"),
        ]
        norm=self.run/"normalized"/"forensic_records.jsonl"
        with norm.open("w",encoding="utf-8",newline="\n") as f:
            for r in self.records:f.write(json.dumps(r)+"\n")
        _dump_json(self.run/"normalized"/"normalization_summary.json",{
            "case_id":"CASE-TEST","run_id":"run-test","records_normalized":len(self.records),
            "forensic_records_jsonl_sha256":_sha(norm)
        })
        with closing(sqlite3.connect(self.run/"timeline"/"timeline.db")) as con:
            con.execute("CREATE TABLE timeline_events(record_id TEXT PRIMARY KEY)")
            con.executemany("INSERT INTO timeline_events VALUES(?)",[(r["record_id"],) for r in self.records[:4]])
            con.commit()
        img={"source_path":"data/media/0/DCIM/test.png","source_sha256":"a"*64,
             "status":"completed", "prediction":{"scene_type":"photo","detections":[
                 {"category":"knife","presence":"depiction_only","why":"knife in illustration"}]}}
        img_p=self.run/"image-auto-gemini"/"findings.jsonl"
        img_p.write_text(json.dumps(img)+"\n",encoding="utf-8")
        _dump_json(self.run/"image-auto-gemini"/"provenance.json",{"findings_sha256":_sha(img_p)})

    def test_full_build_and_exploration(self):
        original_hash=_sha(self.run/"normalized"/"forensic_records.jsonl")
        result=build(self.run)
        self.assertEqual(result["normalized_records"],5)
        self.assertEqual(result["timeline_records"],4)
        self.assertEqual(result["gemini_records"],1)
        self.assertEqual(result["relationships"]["relationships"],1)
        self.assertEqual(result["discovery"]["findings"],1)
        self.assertEqual(verify(self.run)["fts_documents"],6)
        self.assertEqual(_sha(self.run/"normalized"/"forensic_records.jsonl"),original_hash)
        self.assertEqual(len(search(self.run,query="Discord",application="Discord")),2)
        self.assertEqual(len(search(self.run,query="Private",only_timeline=False)),1)
        self.assertEqual(len(search(self.run,query="Private",only_timeline=True)),0)
        self.assertEqual(len(search(self.run,query="knife",source_type="gemini")),1)
        self.assertEqual(len(search(self.run,entity_kind="url",
            entity_value="https://example.org/notes?id=9")),2)
        self.assertEqual(len(search(self.run,entity_kind="phone",
            entity_value="+962790123456")),1)
        self.assertEqual(len(related(self.run,"discord-1")),1)
        self.assertEqual(show(self.run,"discord-1")["evidence"]["raw_data"]["Content"],
                         "Please review https://example.org/notes?id=9")
        self.assertEqual(len(findings(self.run)),1)
        self.assertEqual(stats(self.run)["normalized_records"],5)

    def test_gemini_hash_mismatch_stops_build(self):
        provenance=self.run/"image-auto-gemini"/"provenance.json"
        _dump_json(provenance,{"findings_sha256":"0"*64})
        with self.assertRaises(InvestigationError):
            build(self.run)

    def test_utc_filter_and_unknown_timezone(self):
        build(self.run)
        results=search(self.run,application="Discord",
                       from_utc="2026-11-07",to_utc="2026-11-08")
        self.assertEqual([r["record_id"] for r in results],["discord-1"])
        with self.assertRaises(InvestigationError):
            search(self.run,from_utc="2026-11-07T10:00:00")

    def test_build_does_not_change_image_or_timeline_sources(self):
        image=self.run/"image-auto-gemini"/"findings.jsonl"
        timeline=self.run/"timeline"/"timeline.db"
        before=(_sha(image),_sha(timeline))
        build(self.run)
        self.assertEqual(before,(_sha(image),_sha(timeline)))

    def test_rebuild_is_idempotent(self):
        build(self.run)
        first=(self.run/"investigation"/"correlations.jsonl").read_bytes()
        build(self.run)
        self.assertEqual(first,(self.run/"investigation"/"correlations.jsonl").read_bytes())

    def test_modified_normalized_input_rejected_without_destroying_index(self):
        build(self.run)
        db=self.run/"investigation"/"investigation.db"
        old_hash=_sha(db)
        with (self.run/"normalized"/"forensic_records.jsonl").open("a",encoding="utf-8") as f:
            f.write("{}\n")
        with self.assertRaises(InvestigationError):
            build(self.run)
        self.assertEqual(old_hash,_sha(db))

    def test_indicator_file_is_opt_in(self):
        terms=Path(self.temp.name)/"indicators.json"
        _dump_json(terms,{"terms":["Private note"]})
        build(self.run,terms)
        self.assertTrue(any(f["kind"]=="keyword_indicator" for f in findings(self.run)))

    def test_browser_mirror_is_not_a_cross_app_correlation(self):
        # A parser-family label does not prove a second independent browser.
        self.records[0]["source_export"]="Chrome - Browser History.tsv"
        self.records[0]["category"]="browser_history"
        norm=self.run/"normalized"/"forensic_records.jsonl"
        with norm.open("w",encoding="utf-8",newline="\n") as f:
            for record in self.records:f.write(json.dumps(record)+"\n")
        summary=self.run/"normalized"/"normalization_summary.json"
        obj=json.loads(summary.read_text(encoding="utf-8"))
        obj["forensic_records_jsonl_sha256"]=_sha(norm)
        _dump_json(summary,obj)
        result=build(self.run)
        self.assertEqual(result["relationships"]["relationships"],0)

    def test_no_cross_match_for_system_logs(self):
        build(self.run)
        self.assertFalse(related(self.run,"root-1"))


class EntitySafetyTest(unittest.TestCase):
    def test_url_keeps_meaningful_query(self):
        self.assertNotEqual(normalized_url("https://example.org/a?id=1"),
                            normalized_url("https://example.org/a?id=2"))
    def test_numeric_ids_not_mistaken_for_phone_numbers(self):
        entities=extract_entities({"Message ID":"123456789012345","Content":"nothing"},category="discord")
        self.assertFalse([v for k,v in entities if k=="phone"])
    def test_phone_requires_prefix(self):
        entities=extract_entities({"Body":"call +962 79 012 3456"},category="sms")
        self.assertIn(("phone","+962790123456"),entities)
    def test_url_does_not_copy_credentials(self):
        self.assertIsNone(normalized_url("https://user:password@example.org/test"))


if __name__=="__main__":unittest.main()
