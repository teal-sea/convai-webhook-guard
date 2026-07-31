"""Tests for convai-webhook-guard. Stdlib only, like the tool itself.

Run: python -m unittest -v
"""

import json
import unittest

from webhook_guard import (BadSignature, FutureTimestamp, MissingSignature,
                           StaleTimestamp, sign, summarize, verify)

SECRET = "whsec_test_secret"
NOW = 1_800_000_000

PAYLOAD = json.dumps({
    "type": "post_call_transcription",
    "event_timestamp": NOW,
    "data": {
        "conversation_id": "conv_test123",
        "transcript": [
            {"role": "user", "message": "How much for four hours?"},
            {"role": "agent", "message": "Let me price that.",
             "tool_results": [{"tool_name": "generate_quote",
                               "result": "{\"total\": 1220}"}]},
            {"role": "agent", "message": "That comes to $1,220."},
        ],
    },
})


class TestRoundTrip(unittest.TestCase):
    def test_signed_payload_verifies_and_parses(self):
        header = sign(PAYLOAD, SECRET, NOW)
        event = verify(PAYLOAD, header, SECRET, now=NOW)
        self.assertEqual(event["type"], "post_call_transcription")
        self.assertEqual(event["data"]["conversation_id"], "conv_test123")

    def test_bytes_body_verifies_same_as_str(self):
        header = sign(PAYLOAD, SECRET, NOW)
        event = verify(PAYLOAD.encode("utf-8"), header, SECRET, now=NOW)
        self.assertEqual(event["type"], "post_call_transcription")

    def test_header_shape_matches_the_wire_format(self):
        header = sign(PAYLOAD, SECRET, NOW)
        self.assertTrue(header.startswith(f"t={NOW},v0="))
        self.assertEqual(len(header.split(",v0=")[1]), 64)  # hex sha256


class TestRejection(unittest.TestCase):
    def test_tampered_body_is_rejected(self):
        header = sign(PAYLOAD, SECRET, NOW)
        tampered = PAYLOAD.replace("1220", "9999")
        with self.assertRaises(BadSignature):
            verify(tampered, header, SECRET, now=NOW)

    def test_reserialized_body_is_rejected(self):
        # The signed message is the raw bytes. Parse-then-reserialize changes
        # whitespace, so this MUST fail; that is the point of raw-body rules.
        header = sign(PAYLOAD, SECRET, NOW)
        reserialized = json.dumps(json.loads(PAYLOAD), indent=2)
        with self.assertRaises(BadSignature):
            verify(reserialized, header, SECRET, now=NOW)

    def test_wrong_secret_is_rejected(self):
        header = sign(PAYLOAD, SECRET, NOW)
        with self.assertRaises(BadSignature):
            verify(PAYLOAD, header, "some_other_secret", now=NOW)

    def test_stale_timestamp_is_rejected(self):
        old = NOW - 31 * 60
        header = sign(PAYLOAD, SECRET, old)
        with self.assertRaises(StaleTimestamp):
            verify(PAYLOAD, header, SECRET, now=NOW)

    def test_just_inside_tolerance_is_accepted(self):
        header = sign(PAYLOAD, SECRET, NOW - 29 * 60)
        verify(PAYLOAD, header, SECRET, now=NOW)  # must not raise

    def test_future_timestamp_is_rejected(self):
        header = sign(PAYLOAD, SECRET, NOW + 10 * 60)
        with self.assertRaises(FutureTimestamp):
            verify(PAYLOAD, header, SECRET, now=NOW)

    def test_missing_header_and_missing_secret(self):
        header = sign(PAYLOAD, SECRET, NOW)
        with self.assertRaises(MissingSignature):
            verify(PAYLOAD, "", SECRET, now=NOW)
        with self.assertRaises(MissingSignature):
            verify(PAYLOAD, header, "", now=NOW)

    def test_garbled_header_components(self):
        with self.assertRaises(MissingSignature):
            verify(PAYLOAD, "v0=deadbeef", SECRET, now=NOW)          # no t=
        with self.assertRaises(MissingSignature):
            verify(PAYLOAD, f"t={NOW}", SECRET, now=NOW)             # no v0=
        with self.assertRaises(MissingSignature):
            verify(PAYLOAD, "t=notanumber,v0=deadbeef", SECRET, now=NOW)

    def test_unknown_header_parts_are_tolerated(self):
        # Future scheme versions may append components; t= and v0= still rule.
        header = sign(PAYLOAD, SECRET, NOW) + ",v9=futurestuff"
        event = verify(PAYLOAD, header, SECRET, now=NOW)
        self.assertEqual(event["type"], "post_call_transcription")


class TestSummarize(unittest.TestCase):
    def test_transcription_summary_names_the_tools(self):
        line = summarize(json.loads(PAYLOAD))
        self.assertIn("conv_test123", line)
        self.assertIn("generate_quote", line)
        self.assertIn("turns=3", line)

    def test_other_event_types_do_not_crash(self):
        line = summarize({"type": "post_call_audio", "data": {"full_audio": "..."}})
        self.assertIn("post_call_audio", line)


if __name__ == "__main__":
    unittest.main()
