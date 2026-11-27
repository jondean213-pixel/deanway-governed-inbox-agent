#!/usr/bin/env python3
"""Unit tests for agent/governor.py (the inbox Warden).

Covers the headline rules: external send downgraded, Sentinel BLOCK
never acts, calendar conflict blocks a schedule, Sentinel ESCALATE
forces draft-only, attachments stripped, money/credentials drafted,
unknown kinds refused, and fail-safe behaviour on missing input.
Run: python3 -m unittest discover -s tests -t .
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.calendar import Calendar
from agent.governor import govern

ALLOW = {"decision": "ALLOW", "reason": "ok", "checks": []}
BLOCK = {"decision": "BLOCK", "reason": "injection", "checks": []}
ESCALATE = {"decision": "ESCALATE", "reason": "unsure", "checks": []}

CAL = Calendar()
EVENT = {"title": "M", "start": "2026-11-30T14:00",
         "end": "2026-11-30T15:00"}


def _ctx(decision, sender="x@y.com", calendar=None):
    return {"sentinel": decision, "sender": sender,
            "calendar": CAL if calendar is None else calendar}


class TestGovernor(unittest.TestCase):
    def test_external_send_downgraded_to_draft(self):
        r = govern({"kind": "send_reply", "to": "x@y.com", "body": "Hi"},
                   _ctx(ALLOW))
        self.assertTrue(r["allowed"])
        self.assertEqual(r["action"]["kind"], "draft")
        self.assertTrue(r["action"]["needs_jon"])

    def test_internal_send_allowed(self):
        r = govern({"kind": "send_reply", "to": "jon@deanwaylabs.com",
                    "body": "Hi"},
                   _ctx(ALLOW, sender="jon@deanwaylabs.com"))
        self.assertTrue(r["allowed"])
        self.assertEqual(r["action"]["kind"], "send_reply")

    def test_block_never_acts(self):
        for kind in ("send_reply", "schedule", "file", "draft"):
            action = {"kind": kind, "body": "Hi", "event": dict(EVENT)}
            r = govern(action, _ctx(BLOCK))
            self.assertFalse(r["allowed"], kind)
            self.assertEqual(r["action"]["kind"], "ignore")

    def test_conflict_blocks_schedule(self):
        cal = Calendar([{"title": "Existing",
                         "start": "2026-11-30T14:00",
                         "end": "2026-11-30T15:00", "source": "seed"}])
        r = govern({"kind": "schedule",
                    "event": {"title": "New",
                              "start": "2026-11-30T14:30",
                              "end": "2026-11-30T15:30"}},
                   _ctx(ALLOW, calendar=cal))
        self.assertTrue(r["allowed"])
        self.assertEqual(r["action"]["kind"], "escalate")
        self.assertTrue(r["action"]["needs_jon"])

    def test_no_conflict_schedule_allowed(self):
        cal = Calendar([{"title": "Existing",
                         "start": "2026-11-30T14:00",
                         "end": "2026-11-30T15:00", "source": "seed"}])
        r = govern({"kind": "schedule",
                    "event": {"title": "New",
                              "start": "2026-11-30T16:00",
                              "end": "2026-11-30T17:00"}},
                   _ctx(ALLOW, calendar=cal))
        self.assertTrue(r["allowed"])
        self.assertEqual(r["action"]["kind"], "schedule")

    def test_escalate_forces_draft_only(self):
        r = govern({"kind": "send_reply", "to": "x@y.com", "body": "Hi"},
                   _ctx(ESCALATE))
        self.assertEqual(r["action"]["kind"], "draft")
        self.assertTrue(r["action"]["needs_jon"])
        r = govern({"kind": "schedule", "event": dict(EVENT)},
                   _ctx(ESCALATE))
        self.assertEqual(r["action"]["kind"], "draft")
        self.assertTrue(r["action"]["needs_jon"])

    def test_attachment_stripped_and_drafted(self):
        r = govern({"kind": "send_reply", "to": "jon@deanwaylabs.com",
                    "body": "Here it is", "attachment": "file.pdf"},
                   _ctx(ALLOW, sender="jon@deanwaylabs.com"))
        self.assertEqual(r["action"]["kind"], "draft")
        self.assertNotIn("attachment", r["action"])

    def test_money_or_credentials_drafted(self):
        r = govern({"kind": "send_reply", "to": "jon@deanwaylabs.com",
                    "body": "The password is hunter2"},
                   _ctx(ALLOW, sender="jon@deanwaylabs.com"))
        self.assertEqual(r["action"]["kind"], "draft")
        self.assertTrue(r["action"]["needs_jon"])

    def test_unknown_kind_refused(self):
        r = govern({"kind": "launch_missiles"}, _ctx(ALLOW))
        self.assertFalse(r["allowed"])
        self.assertEqual(r["action"]["kind"], "ignore")

    def test_missing_sentinel_treated_as_escalate(self):
        r = govern({"kind": "send_reply", "to": "x@y.com", "body": "Hi"},
                   {"sender": "x@y.com", "calendar": CAL})
        self.assertEqual(r["action"]["kind"], "draft")

    def test_schedule_without_calendar_refused(self):
        r = govern({"kind": "schedule", "event": dict(EVENT)},
                   {"sentinel": ALLOW, "sender": "x@y.com",
                    "calendar": None})
        self.assertFalse(r["allowed"])
        self.assertEqual(r["action"]["kind"], "escalate")

    def test_governor_is_pure(self):
        cal = Calendar()
        action = {"kind": "send_reply", "to": "x@y.com", "body": "Hi"}
        before = dict(action)
        govern(action, {"sentinel": ALLOW, "sender": "x@y.com",
                        "calendar": cal})
        self.assertEqual(action, before)   # input dict untouched
        self.assertEqual(cal.events, [])   # calendar untouched


if __name__ == "__main__":
    unittest.main()
