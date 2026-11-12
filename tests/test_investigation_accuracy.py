"""Evidence accuracy regressions from the Android 13 image and rooted-phone tests."""
from __future__ import annotations
from contextlib import closing
import json
import sqlite3
import unittest
from pathlib import Path

import test_investigation_phase as _helpers
from test_investigation_phase import _record,_dump_json,_sha
from investigation.pipeline import build,verify
from investigation.evidence_search import search,show,findings
from investigation.timeline_views import timeline_events,timeline_audit
from investigation.source_classification import classify,image_label_conflicts


class InvestigationAccuracyTests(unittest.TestCase):
    def setUp(self):
        _helpers.InvestigationPhaseTest.setUp(self)

    def rewrite(self):
        p=self.run/"normalized/forensic_records.jsonl"
        p.write_text(''.join(json.dumps(r,ensure_ascii=False)+'\n' for r in self.records),encoding='utf-8')
        s=self.run/"normalized/normalization_summary.json"
        d=json.loads(s.read_text(encoding='utf-8'))
        d['records_normalized']=len(self.records)
        d['forensic_records_jsonl_sha256']=_sha(p)
        _dump_json(s,d)
        # Avoid original timeline referencing records which were replaced.
        with closing(sqlite3.connect(self.run/"timeline/timeline.db")) as con:
            con.execute('DELETE FROM timeline_events')
            con.commit()

    def threema_records(self):
        base={"Call Duration (s)":"","Call Status":"","Contact":"DFIR Two",
              "Content Type":"Call","Created":"2022-11-25 14:09:21.171000+00:00",
              "Direction":"Received","State":"","Text / Filename / Address":""}
        call=_record('threema-call-1','other','Threema - Messages.tsv','',
                     '2022-11-25T14:09:21.171000Z')
        call['raw_data']=base
        msg=_record('threema-text-1','other','Threema - Messages.tsv','',
                     '2022-11-25T14:12:27.919000Z')
        msg['raw_data']={"Contact":"DFIR Two","Content Type":"Text",
            "Direction":"Sent","Text / Filename / Address":"I deleted it.",
            "State":"READ","Created":"2022-11-25 14:12:27.919000+00:00"}
        copy=json.loads(json.dumps(msg))
        copy['record_id']='threema-text-copy'
        copy['source_row']=49
        self.records=[call,msg,copy]
        self.rewrite()

    def test_threema_call_is_not_deleted_message(self):
        self.threema_records()
        build(self.run)
        call=show(self.run,'threema-call-1')
        self.assertEqual(call['index']['application'],'Threema')
        self.assertEqual(call['index']['event_type'],'call_record_received')
        self.assertEqual(call['index']['category'],'communications')
        self.assertEqual(call['index']['in_timeline'],0)
        self.assertEqual(call['index']['investigator_timeline'],1)
        self.assertEqual(call['evidence']['raw_data']['Content Type'],'Call')
        self.assertFalse(any('deleted' in f['title'].lower() for f in findings(self.run)))

    def test_recovered_acknowledgement_not_evidence_of_deletion(self):
        self.threema_records()
        build(self.run)
        record=show(self.run,'threema-text-1')
        self.assertEqual(record['index']['event_type'],'message_sent')
        self.assertEqual(record['evidence']['raw_data']['Text / Filename / Address'],'I deleted it.')
        self.assertEqual(search(self.run,query='deleted',application='Threema')[0]['application'],'Threema')
        self.assertNotIn('deletion',record['index']['event_type'])

    def test_investigator_timeline_deduplicates_mirrored_exports(self):
        self.threema_records()
        build(self.run)
        self.assertEqual(timeline_events(self.run,view='original'),[])
        events=timeline_events(self.run,view='investigator',application='Threema')
        self.assertEqual(len(events),2)
        self.assertEqual([e['event_type'] for e in events],['call_record_received','message_sent'])
        highlights=timeline_events(self.run,view='highlights',application='Threema')
        self.assertEqual([e['event_type'] for e in highlights],['call_record_received','message_sent'])
        self.assertTrue(all(row['timeline_priority']=='high' for row in highlights))
        self.assertEqual(events[1]['source_observation_count'],2)
        self.assertEqual(len(timeline_events(self.run,view='investigator',include_copies=True)),3)
        self.assertEqual(len(timeline_events(self.run,view='comprehensive')),2)
        report=timeline_audit(self.run)
        self.assertEqual(report['investigator_timeline_observations'],3)
        self.assertEqual(report['investigator_distinct_events'],2)
        self.assertEqual(report['comprehensive_timestamped_observations'],3)
        self.assertEqual(verify(self.run)['timeline_records'],0)
        self.assertTrue(report['source_timeline_unchanged'])

    def test_telemetry_application_attribution_without_user_action_inference(self):
        self.records=[_record('network','other','Netstats.tsv','system',
                              '2022-11-25T14:00:00Z')]
        self.rewrite()
        build(self.run)
        rec=show(self.run,'network')
        self.assertEqual(rec['index']['application'],'Android Network Statistics')
        self.assertEqual(rec['index']['category'],'system_telemetry')
        self.assertEqual(rec['index']['investigator_timeline'],0)
        self.assertEqual(len(timeline_events(self.run,view='comprehensive')),1)
        self.assertEqual(timeline_events(self.run,view='investigator'),[])

    def test_crossbow_mislabeled_rifle_is_audited_not_discovered_as_firearm(self):
        self.records=[]
        self.rewrite()
        file=self.run/'image-auto-gemini/findings.jsonl'
        invalid={"source_path":"media/0/Download/MEGA Downloads/2021-08-10 19.22.30.jpg",
                 "source_sha256":"1"*64,"status":"completed",
                 "prediction":{"scene_type":"screenshot",
                    "notes":"meme screenshot with figures holding crossbows",
                    "detections":[{"category":"rifle","presence":"depiction_only",
                                   "why":"Depiction of a medieval crossbow held by figures in an illustration."}]}}
        self.assertEqual(len(image_label_conflicts(invalid)),1)
        file.write_text(json.dumps(invalid)+'\n',encoding='utf-8')
        _dump_json(self.run/'image-auto-gemini/provenance.json',{'findings_sha256':_sha(file)})
        result=build(self.run)
        self.assertEqual(result['media_classification_issues'],1)
        self.assertEqual(result['discovery']['by_kind'].get('ai_media_indicator',0),0)
        found=search(self.run,query='rifle',source_type='gemini')
        self.assertEqual(len(found),1)
        self.assertIn('conflicting',found[0]['source_context'])
        self.assertEqual(verify(self.run)['media_classification_issues'],1)
        self.assertEqual(len(timeline_audit(self.run)['media_classification_issues']),1)
        self.assertEqual(show(self.run,found[0]['record_id'])['evidence']['prediction']['detections'][0]['category'],'rifle')

    def test_genuine_model_label_still_unverified_lead(self):
        self.records=[]
        self.rewrite()
        file=self.run/'image-auto-gemini/findings.jsonl'
        valid={"source_path":"media/0/Download/photo.jpg","source_sha256":"1"*64,
               "status":"completed","prediction":{"scene_type":"photo",
               "notes":"A rifle placed on a table.",
               "detections":[{"category":"rifle","presence":"real_object_in_scene",
                "why":"A long gun appears on a table"}]}}
        file.write_text(json.dumps(valid)+'\n',encoding='utf-8')
        _dump_json(self.run/'image-auto-gemini/provenance.json',{'findings_sha256':_sha(file)})
        result=build(self.run)
        self.assertEqual(result['media_classification_issues'],0)
        self.assertEqual(result['discovery']['by_kind']['ai_media_indicator'],1)
        self.assertEqual(findings(self.run)[0]['strength'],'unverified')

    def test_weak_cross_app_url_kept_as_relationship_not_lead(self):
        a=_record('discord-old','discord','Discord - Cached Messages.tsv',
                  'https://example.org/shared?x=9','2022-11-01T00:00:00Z')
        b=_record('chrome-new','chromium','Chrome - Web Visits.tsv',
                  'https://example.org/shared?x=9','2022-11-25T00:00:00Z')
        self.records=[a,b]
        self.rewrite()
        result=build(self.run)
        self.assertEqual(result['relationships']['relationships'],1)
        self.assertEqual(result['discovery']['by_kind'].get('cross_app_link',0),0)

    def test_negative_or_missing_date_never_promotes_to_investigator_timeline(self):
        result=classify('Threema - Messages.tsv','other','artifact_observation',
                        {'Content Type':'Text','Direction':'Sent','Text / Filename / Address':'hey'},
                        'Unknown source',timestamp_status='unknown_timezone')
        self.assertEqual(result.application,'Threema')
        self.assertFalse(result.investigator_event)

if __name__=='__main__':unittest.main()
