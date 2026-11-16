"""Regression tests for the finalized investigator-facing Evidence Finder."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import unittest

import test_investigation_phase as helpers
from test_investigation_phase import _record, _dump_json, _sha
from investigation.pipeline import build, verify
from investigation.evidence_search import search, show, related, findings, media_groups, stats
from investigation.entity_extractor import normalized_media_path, extract_media_paths
from investigation.evidence_index import InvestigationError


class InvestigationQualityTest(unittest.TestCase):
    def setUp(self):
        helpers.InvestigationPhaseTest.setUp(self)

    def rewrite_normalized(self):
        p=self.run/"normalized"/"forensic_records.jsonl"
        p.write_text("".join(json.dumps(r)+"\n" for r in self.records),encoding="utf-8")
        summary=self.run/"normalized"/"normalization_summary.json"
        obj=json.loads(summary.read_text(encoding="utf-8"))
        obj["records_normalized"]=len(self.records)
        obj["forensic_records_jsonl_sha256"]=_sha(p)
        _dump_json(summary,obj)

    def add_gemini(self, filename:str,sha:str,category="knife"):
        p=self.run/"image-auto-gemini"/"findings.jsonl"
        record={"source_path":filename,"source_sha256":sha,"status":"reused",
                "prediction":{"detections":[{"category":category,"presence":"depiction_only"}]}}
        with p.open("a",encoding="utf-8") as f:f.write(json.dumps(record)+"\n")
        _dump_json(self.run/"image-auto-gemini"/"provenance.json",{"findings_sha256":_sha(p)})

    def test_search_matches_explain_actual_fields(self):
        build(self.run)
        result=search(self.run,query="review",application="Discord")
        self.assertEqual(result[0]["record_id"],"discord-1")
        self.assertEqual(result[0]["match_reason"],"Message or description")
        self.assertTrue(any("⟦review⟧" in x["snippet"].casefold() for x in result[0]["matches"]))
        self.assertEqual(result[0]["source_context"],"ALEAPP export: Discord - Cached Messages.tsv")

    def test_system_acquisition_noise_hidden_unless_requested(self):
        self.records[3]["raw_data"]["Content"]="Magisk shell checked combat_knife.jpg"
        self.rewrite_normalized()
        build(self.run)
        self.assertFalse(any(r["record_id"]=="root-1" for r in search(self.run,query="knife")))
        self.assertEqual(search(self.run,query="knife",application="Magisk / System")[0]["record_id"],"root-1")
        self.assertTrue(any(r["record_id"]=="root-1" for r in search(self.run,query="knife",include_system=True)))
        self.assertEqual(search(self.run,category="root_access")[0]["record_id"],"root-1")

    def test_non_timeline_artifact_still_searchable(self):
        build(self.run)
        self.assertEqual([r["record_id"] for r in search(self.run,query="Private")],["other-1"])
        self.assertEqual(search(self.run,query="Private",only_timeline=True),[])

    def test_gemini_media_attribution_not_guessing_app(self):
        build(self.run)
        r=search(self.run,query="knife",source_type="gemini")[0]
        self.assertEqual(r["application"],"Android Shared Storage")
        self.assertIn("unverified",r["source_context"])

    def test_same_sha_group_is_not_an_investigative_lead(self):
        self.add_gemini("/sdcard/Pictures/copy.png","a"*64)
        build(self.run)
        groups=media_groups(self.run)
        self.assertEqual(len(groups),1)
        self.assertEqual(groups[0]["member_count"],2)
        self.assertEqual(len([x for x in findings(self.run) if x["kind"]=="ai_media_indicator"]),1)
        self.assertEqual(len([x for x in findings(self.run) if x["kind"]=="cross_app_link"]),0)
        self.assertFalse(any(x["kind"]=="technical_media_duplicate" for x in findings(self.run)))
        self.assertEqual(verify(self.run)["media_groups"],1)

    def test_exact_path_matches_across_aliases(self):
        self.records.append(_record("photo-1","photos","Emulated Storage Metadata - Images.tsv",
                                    "test image","2026-11-07T10:10:00Z"))
        self.records[-1]["raw_data"]["Path"]="/storage/emulated/0/DCIM/test.png"
        self.rewrite_normalized()
        build(self.run)
        matches=related(self.run,"photo-1")
        self.assertTrue(any(x["shared_kind"]=="media_path" for x in matches))
        self.assertEqual(normalized_media_path("data/media/0/DCIM/test.png"),
                         "/storage/emulated/0/DCIM/test.png")
        self.assertEqual(search(self.run,entity_kind="media_path",
            entity_value="/sdcard/DCIM/test.png")[0]["category"],"photos")

    def test_grouped_search_retains_each_original_evidence_id(self):
        self.records.append(_record("photo-1","photos","Emulated Storage Metadata - Images.tsv",
                                    "test image","2026-11-07T10:10:00Z"))
        self.records[-1]["raw_data"]["Path"]="/storage/emulated/0/DCIM/test.png"
        self.rewrite_normalized()
        build(self.run)
        grouped=search(self.run,query="test",group_media=True,limit=20)
        self.assertTrue(any(r.get("media_group",{}).get("member_count",0)==2 for r in grouped))
        matched=next(r for r in grouped if r.get("media_group",{}).get("member_count",0)==2)
        self.assertIn("photo-1",matched["media_group"]["record_ids"])
        self.assertEqual(len(matched["media_group"]["record_ids"]),2)
        paths=media_groups(self.run,kind="path")
        self.assertTrue(any(g["member_count"]==2 and g["classification"]=="same_path_observations" for g in paths))
        self.assertEqual(verify(self.run)["media_path_groups"],1)
        self.assertFalse(any(f["kind"]=="media_reference" for f in findings(self.run)))

    def test_filename_alone_not_media_match(self):
        self.records.append(_record("photo-1","photos","Emulated Storage Metadata - Images.tsv",
                                    "test image",None))
        self.records[-1]["raw_data"]["Path"]="/storage/emulated/0/Pictures/test.png"
        self.rewrite_normalized()
        build(self.run)
        self.assertFalse(any(x["shared_kind"]=="media_path" for x in related(self.run,"photo-1")))
        self.assertEqual(extract_media_paths({"Source DB Path":"/sdcard/test.png"},None,"photos"),set())

    def test_discord_message_to_download_link_uses_exact_url(self):
        self.records.append(_record("download-1","downloads","Emulated Storage Metadata - Downloads.tsv",
                                    "download metadata","2026-11-07T10:05:00Z"))
        self.records[-1]["raw_data"]["Download URI"]="https://example.org/notes?id=9"
        self.rewrite_normalized()
        build(self.run)
        self.assertTrue(any(x["rule_id"]=="message_download_url_v1" for x in related(self.run,"discord-1")))
        self.assertTrue(any(f["kind"]=="communication_media_link" for f in findings(self.run)))
        self.assertFalse(any(x["rule_id"]=="message_download_url_v1" for x in related(self.run,"root-1")))

    def test_invalid_timezone_calendar_date_rejected(self):
        build(self.run)
        with self.assertRaises(InvestigationError):
            search(self.run,from_utc="2026-02-31")

    def test_source_mutation_refused_by_details_and_verify(self):
        build(self.run)
        p=self.run/"image-auto-gemini"/"findings.jsonl"
        p.write_text(p.read_text(encoding="utf-8").replace('knife','rifle'),encoding="utf-8")
        with self.assertRaises(InvestigationError):verify(self.run)
        with self.assertRaises(InvestigationError):
            show(self.run,search(self.run,source_type="gemini")[0]["record_id"])

    def test_investigator_findings_have_source_references(self):
        build(self.run)
        result=findings(self.run)
        self.assertTrue(all(f["evidence_ids"] for f in result))
        self.assertTrue(all(f["is_ai_generated"] in (0,1) for f in result))
        self.assertTrue(all("criminal" not in f["title"].casefold() for f in result))
        self.assertEqual(stats(self.run)["schema_version"],"2.6")


if __name__=="__main__":unittest.main()
