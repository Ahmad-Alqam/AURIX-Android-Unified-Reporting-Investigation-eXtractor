"""Regression: Discord cached *messages* belong in Highlights; API responses do not."""
from __future__ import annotations

from contextlib import closing
import json
import sqlite3
import unittest

from investigation.pipeline import build, verify
from investigation.evidence_search import show
from investigation.source_classification import classify
from investigation.timeline_views import timeline_events, timeline_audit
from test_investigation_phase import InvestigationPhaseTest, _record, _sha, _dump_json


MESSAGE_EXPORT = "Discord - Cached Messages (API cache).tsv"
API_EXPORT = "Discord - API Cache Entries.tsv"


def discord_row(record_id, timestamp="2026-10-28T15:04:36.374000Z", **raw):
    record = _record(record_id, "discord", MESSAGE_EXPORT, "", timestamp,
                     origin="message", actor="example-user")
    record["event_type"] = "discord_message_record_created"
    record["raw_data"] = {
        "Message ID": record_id,
        "Timestamp": timestamp or "",
        "Channel ID": "12345",
        "Direction": "",  # The cached response does not establish direction.
        "Content": "",
        "Attachment Filenames": "",
        **raw,
    }
    return record


class DiscordCachedMessageTimelineTests(unittest.TestCase):
    def setUp(self):
        InvestigationPhaseTest.setUp(self)

    def write_records(self, records):
        norm = self.run / "normalized" / "forensic_records.jsonl"
        norm.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records),
                        encoding="utf-8")
        summary = self.run / "normalized" / "normalization_summary.json"
        obj = json.loads(summary.read_text(encoding="utf-8"))
        obj["records_normalized"] = len(records)
        obj["forensic_records_jsonl_sha256"] = _sha(norm)
        _dump_json(summary, obj)
        with closing(sqlite3.connect(self.run / "timeline" / "timeline.db")) as con:
            con.execute("DELETE FROM timeline_events")
            con.executemany("INSERT INTO timeline_events VALUES(?)",
                            [(r["record_id"],) for r in records if r.get("timestamp_utc")])
            con.commit()

    def test_messages_are_highlights_but_generic_api_cache_is_not(self):
        msg = discord_row("message-text", Content="A message recovered from a cached API response")
        attachment = discord_row("message-attachment", "2026-10-28T15:07:30.838000Z",
                                 **{"Attachment Filenames": "test.jpg"})
        # Discord can have message IDs for type-3 call/system entries without text.
        metadata_only = discord_row("message-metadata", "2026-11-04T16:05:01.645000Z",
                                    **{"Message Type (as stored)": "3"})
        api = _record("api-response", "discord_cache", API_EXPORT, "",
                      "2026-10-28T15:08:00Z", origin="observation")
        api["event_type"] = "discord_api_response_cached"
        api["raw_data"] = {"URL": "https://discord.com/api/v9/quests/@me",
                           "Received": "2026-10-28T15:08:00Z"}
        missing_id = discord_row("message-no-id", "2026-10-28T15:09:00Z",
                                 **{"Message ID": "", "Content": "Incomplete record"})
        uncertain = discord_row("message-uncertain", None,
                                Content="Cached message without a parsed timestamp")
        self.write_records([msg, attachment, metadata_only, api, missing_id, uncertain])
        source_before = _sha(self.run / "normalized" / "forensic_records.jsonl")
        timeline_before = _sha(self.run / "timeline" / "timeline.db")

        result = build(self.run)
        self.assertEqual(result["schema_version"], "2.6")
        self.assertEqual(verify(self.run)["normalized_records"], 6)
        self.assertEqual(source_before, _sha(self.run / "normalized" / "forensic_records.jsonl"))
        self.assertEqual(timeline_before, _sha(self.run / "timeline" / "timeline.db"))
        highlights = timeline_events(self.run, view="highlights", application="Discord")
        self.assertEqual({r["record_id"] for r in highlights},
                         {"message-text", "message-attachment", "message-metadata"})
        self.assertTrue(all(r["event_type"] == "discord_cached_message_record" for r in highlights))
        self.assertTrue(all(r["timeline_priority"] == "high" for r in highlights))
        self.assertTrue(all(r["timeline_selection_reason"] == "discord_cached_message_artifact"
                            for r in highlights))
        self.assertEqual({r["record_id"] for r in timeline_events(self.run, view="investigator",
                                                                  application="Discord")},
                         {"message-text", "message-attachment", "message-metadata"})
        self.assertEqual(len(timeline_events(self.run, view="original", application="Discord")), 5)
        self.assertEqual(len(timeline_events(self.run, view="comprehensive", application="Discord")), 5)
        self.assertEqual(show(self.run, "api-response")["index"]["timeline_selection_reason"],
                         "technical_cache")
        self.assertEqual(show(self.run, "message-no-id")["index"]["investigator_timeline"], 0)
        self.assertEqual(show(self.run, "message-uncertain")["index"]["investigator_timeline"], 0)
        self.assertIn("not prove", show(self.run, "message-text")["index"]["source_context"])
        audit = timeline_audit(self.run)
        self.assertEqual(audit["highlights_timeline_observations"], 3)

    def test_only_exact_decoded_discord_message_export_is_special(self):
        valid = classify(MESSAGE_EXPORT, "discord", "discord_message_record_created",
                         {"Message ID": "123", "Content": "test", "Direction": ""},
                         "Discord", timestamp_status="parsed_utc")
        self.assertEqual(valid.event_type, "discord_cached_message_record")
        self.assertTrue(valid.investigator_event)
        for source in (API_EXPORT, "Discord - Unknown HTTP cache.tsv"):
            other = classify(source, "discord_cache", "discord_api_response_cached",
                             {"Message ID": "123", "Content": "test"},
                             "Discord", timestamp_status="parsed_utc")
            self.assertNotEqual(other.event_type, "discord_cached_message_record")
        bad = classify(MESSAGE_EXPORT, "discord", "discord_message_record_created",
                       {"Message ID": "123", "Content": "test"},
                       "Discord", timestamp_status="unknown_timezone")
        self.assertFalse(bad.investigator_event)


if __name__ == "__main__":
    unittest.main()
