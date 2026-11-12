"""AI investigation tests use mocked transport. No user evidence/API calls leave machine."""
from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from test_investigation_phase import InvestigationPhaseTest, _sha
from investigation.ai_investigation import (
    analyze,preflight,saved_insights,verify_ai,_minimize,_validate_plan,
    _validate_insight,_call_model,_choose_question,
)
from investigation.evidence_index import InvestigationError
from investigation.pipeline import build

CONFIG={
    "model":"gemini-3.5-flash-lite","key":"very-secret-test-key","timeout":10,
    "authorized_gate":True,"api_url":"https://generativelanguage.googleapis.com/test",
    "enabled":True,"authorized":True,"free_confirmed":True,"key_present":True,
}


def _fake_analysis(data):
    aliases=[entry["ref"] for entry in data["evidence"]]
    return {
        "answer":"The provided excerpts show messages and an image interpretation; insufficient to infer malicious intent.",
        "overview":"Selected records only; benign development/testing possible.",
        "leads":[
            {"title":"Potential shared reference","observation":"A URL appeared in two records.",
             "interpretation":"Exact match only, not causality.",
             "alternative_explanation":"Routine sharing of a document or a test file.",
             "kind":"communication","evidence_aliases":aliases[:2]},
            {"title":"Fabricated","observation":"This should not appear.",
             "interpretation":"Unjustified","alternative_explanation":"None",
             "kind":"claim","evidence_aliases":["R999"]},
        ],
        "limitations":["Only selected excerpts analyzed."],
        "follow_up_questions":["Are message participants known?"],
    }


class AIInvestigationTest(InvestigationPhaseTest):
    def setUp(self):
        super().setUp()
        build(self.run)

    def test_existing_authorization_and_explicit_consent_required(self):
        with patch("investigation.ai_investigation._load_shared_config",return_value=CONFIG),\
             patch("investigation.ai_investigation._call_model") as call:
            with self.assertRaises(InvestigationError):
                analyze(self.run,mode="discover",max_records=10)
            call.assert_not_called()

    def test_missing_existing_cloud_authorization_prevents_upload(self):
        cfg={**CONFIG,"authorized_gate":False}
        with patch("investigation.ai_investigation._load_shared_config",return_value=cfg),\
             patch("investigation.ai_investigation._call_model") as call:
            with self.assertRaises(InvestigationError):
                analyze(self.run,mode="discover",max_records=10,authorize_text_upload=True)
            call.assert_not_called()

    def test_general_discovery_is_source_linked_and_bounded(self):
        observed=[]
        def fake_model(cfg,task,prompt,data):
            observed.append((task,data))
            self.assertLessEqual(len(data["evidence"]),10)
            self.assertFalse(data["selection"]["source_is_complete_case"])
            return _fake_analysis(data)
        with patch("investigation.ai_investigation._load_shared_config",return_value=CONFIG),\
             patch("investigation.ai_investigation._call_model",side_effect=fake_model):
            result=analyze(self.run,mode="discover",max_records=10,authorize_text_upload=True)
        self.assertEqual(len(observed),1)
        self.assertEqual(result["mode"],"discover")
        self.assertEqual(result["model"],CONFIG["model"])
        self.assertEqual(len(result["analysis"]["leads"]),1)  # R999 discarded
        self.assertIn(result["analysis"]["leads"][0]["evidence_ids"][0],result["context_record_ids"])
        self.assertFalse(result["coverage"]["exhaustive"])
        self.assertTrue(Path(result["analysis_file"]).is_file())
        self.assertEqual(verify_ai(self.run)["saved_analyses"],1)
        self.assertEqual(len(saved_insights(self.run)),1)
        self.assertTrue(result["AI_UNVERIFIED"])
        self.assertNotIn(CONFIG["key"],Path(result["analysis_file"]).read_text())

    def test_ai_ask_plans_search_and_then_reasons_over_matched_records(self):
        observed=[]
        def fake_model(cfg,task,prompt,data):
            observed.append((task,data))
            if task=="plan":return {"terms":["review", "notes"],"applications":["Discord"],"explanation":"Target Discord content"}
            return _fake_analysis(data)
        with patch("investigation.ai_investigation._load_shared_config",return_value=CONFIG),\
             patch("investigation.ai_investigation._call_model",side_effect=fake_model):
            doc=analyze(self.run,mode="ask",question="What do Discord messages say about reviewing notes?",
                        max_records=10,authorize_text_upload=True)
        self.assertEqual([task for task,_ in observed],["plan","analyze"])
        self.assertIn("discord-1",doc["context_record_ids"])
        self.assertIn("review",doc["selection_plan"]["terms"])
        self.assertEqual(doc["mode"],"ask")
        self.assertFalse(doc["coverage"]["exhaustive"])

    def test_source_mutation_blocks_cloud_upload(self):
        evidence_file=self.run/"normalized"/"forensic_records.jsonl"
        evidence_file.write_text(evidence_file.read_text(encoding="utf-8")+"{}\n",encoding="utf-8")
        with patch("investigation.ai_investigation._load_shared_config",return_value=CONFIG),\
             patch("investigation.ai_investigation._call_model") as call:
            with self.assertRaises(InvestigationError):
                analyze(self.run,mode="discover",max_records=10,authorize_text_upload=True)
            call.assert_not_called()

    def test_ai_analyses_stale_after_rebuild(self):
        with patch("investigation.ai_investigation._load_shared_config",return_value=CONFIG),\
             patch("investigation.ai_investigation._call_model",side_effect=lambda cfg,task,prompt,data:_fake_analysis(data)):
            analyze(self.run,mode="discover",max_records=10,authorize_text_upload=True)
        # Rebuilding can produce a different index summary even when sources unchanged.
        summary_path=self.run/"investigation"/"investigation_summary.json"
        data=json.loads(summary_path.read_text(encoding="utf-8"));data["test_changed"]=True
        summary_path.write_text(json.dumps(data),encoding="utf-8")
        with self.assertRaises(InvestigationError):verify_ai(self.run)

    def test_explicit_app_filter_remains_scoped(self):
        with patch("investigation.ai_investigation._load_shared_config",return_value=CONFIG),\
             patch("investigation.ai_investigation._call_model",side_effect=lambda cfg,task,prompt,data:_fake_analysis(data)):
            doc=analyze(self.run,mode="discover",application="Discord",max_records=10,authorize_text_upload=True)
        self.assertTrue(doc["context_record_ids"])
        self.assertLessEqual(len(doc["context_record_ids"]),10)

    def test_validated_no_candidates_does_not_call_analyzer(self):
        calls=[]
        def fake(cfg,task,prompt,data):
            calls.append(task)
            return {"terms":["nothingshouldmatch989877"],"applications":[],"explanation":"no match"}
        with patch("investigation.ai_investigation._load_shared_config",return_value=CONFIG),\
             patch("investigation.ai_investigation._call_model",side_effect=fake):
            doc=analyze(self.run,mode="ask",question="nothingshouldmatch989877",max_records=10,authorize_text_upload=True)
        self.assertEqual(calls,["plan"])
        self.assertEqual(doc["status"],"no_local_candidates")

    def test_result_alias_validation_and_plan_term_safety(self):
        data={"answer":"a","overview":"o","leads":[
            {"evidence_aliases":["R003", "R999"], "title":"x"},
            {"evidence_aliases":["R999"],"title":"y"}
        ]}
        res=_validate_insight(data,{"R003":"record-real"},12)
        self.assertEqual(len(res["leads"]),1)
        self.assertEqual(res["leads"][0]["evidence_ids"],["record-real"])
        plan=_validate_plan({"terms":["knife; DROP TABLE artifacts;", "meeting"],"applications":["Discord"],"explanation":"x"})
        self.assertNotIn(";", " ".join(plan["terms"]))

    def test_minimization_redacts_tokens_and_query_credentials(self):
        text="See https://example.org/resource?api_key=ABC123&sig=token and password=secret123. alice@example.com +962790123456"
        clean=_minimize(text,900)
        self.assertIn("https://example.org/resource",clean)
        self.assertNotIn("ABC123",clean)
        self.assertNotIn("secret123",clean)
        self.assertNotIn("alice@example.com",clean)
        self.assertNotIn("+962790123456",clean)

    def test_gemini_transport_sends_key_only_as_header(self):
        class FakeResp:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,n):
                result={"answer":"a","overview":"o","leads":[],"limitations":[],"follow_up_questions":[]}
                return json.dumps({"candidates":[{"content":{"parts":[{"text":json.dumps(result)}]}}]}).encode()
        with patch("investigation.ai_investigation.urllib.request.urlopen",return_value=FakeResp()) as send:
            output=_call_model(CONFIG,"analyze","test",{"evidence":[{"ref":"R001","body":"irrelevant"}]})
        self.assertEqual(output["answer"],"a")
        request=send.call_args.args[0]
        self.assertNotIn(CONFIG["key"],request.full_url)
        self.assertNotIn(CONFIG["key"],request.data.decode())
        self.assertEqual(request.get_header("X-goog-api-key"),CONFIG["key"])


if __name__=="__main__":unittest.main()
