#!/usr/bin/env python3
"""Unit tests for agent/calendar.py.

Covers conflict detection (overlap, adjacency, containment) and
parse_times (ISO, month names, tomorrow, weekdays, no-time).
Run: python3 -m unittest discover -s tests -t .
"""

import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.calendar import Calendar, parse_times

# Verified with `date -d`: 2026-11-27 is a Friday, 2026-11-30 a Monday.
REF = datetime(2026, 11, 27)


class TestCalendarConflicts(unittest.TestCase):
    def test_add_and_conflicts(self):
        cal = Calendar()
        self.assertTrue(cal.add({"title": "A", "start": "2026-11-30T14:00",
                                 "end": "2026-11-30T15:00",
                                 "source": "t"}))
        # Overlapping event is refused.
        self.assertFalse(cal.add({"title": "B",
                                  "start": "2026-11-30T14:30",
                                  "end": "2026-11-30T15:30",
                                  "source": "t"}))
        self.assertEqual(len(cal.conflicts(
            {"title": "C", "start": "2026-11-30T14:30",
             "end": "2026-11-30T15:30"})), 1)
        # Adjacent (end == start) is NOT a conflict.
        self.assertEqual(cal.conflicts(
            {"title": "D", "start": "2026-11-30T15:00",
             "end": "2026-11-30T16:00"}), [])
        self.assertTrue(cal.add({"title": "E",
                                 "start": "2026-11-30T15:00",
                                 "end": "2026-11-30T16:00",
                                 "source": "t"}))
        self.assertEqual(len(cal.events), 2)

    def test_containment_is_conflict(self):
        cal = Calendar([{"title": "Big", "start": "2026-11-30T14:00",
                         "end": "2026-11-30T17:00", "source": "t"}])
        self.assertEqual(len(cal.conflicts(
            {"title": "Small", "start": "2026-11-30T15:00",
             "end": "2026-11-30T16:00"})), 1)

    def test_unparseable_event_never_added(self):
        cal = Calendar()
        self.assertFalse(cal.add({"title": "Bad", "start": "not-a-date",
                                  "end": "also-bad"}))
        self.assertEqual(cal.events, [])


class TestParseTimes(unittest.TestCase):
    def test_parse_iso(self):
        got = parse_times("Let's meet 2026-11-30 14:00.", reference=REF)
        self.assertEqual(got, [(datetime(2026, 11, 30, 14, 0),
                                datetime(2026, 11, 30, 15, 0))])

    def test_parse_month_name(self):
        got = parse_times("How about Nov 30 2pm?", reference=REF)
        self.assertEqual(got, [(datetime(2026, 11, 30, 14, 0),
                                datetime(2026, 11, 30, 15, 0))])

    def test_parse_month_name_with_minutes(self):
        got = parse_times("November 30 at 2:30pm works.", reference=REF)
        self.assertEqual(got, [(datetime(2026, 11, 30, 14, 30),
                                datetime(2026, 11, 30, 15, 30))])

    def test_parse_day_first(self):
        got = parse_times("30 Nov 2pm?", reference=REF)
        self.assertEqual(got, [(datetime(2026, 11, 30, 14, 0),
                                datetime(2026, 11, 30, 15, 0))])

    def test_parse_tomorrow(self):
        got = parse_times("Can we do tomorrow 3pm?", reference=REF)
        self.assertEqual(got, [(datetime(2026, 11, 28, 15, 0),
                                datetime(2026, 11, 28, 16, 0))])

    def test_parse_weekday(self):
        # REF is Friday Nov 27; the next Monday is Nov 30.
        got = parse_times("Monday 10am?", reference=REF)
        self.assertEqual(got, [(datetime(2026, 11, 30, 10, 0),
                                datetime(2026, 11, 30, 11, 0))])

    def test_parse_nothing(self):
        self.assertEqual(
            parse_times("No date here at all.", reference=REF), [])
        # A date with no time is not schedulable — never invent one.
        self.assertEqual(
            parse_times("Sometime on Nov 30.", reference=REF), [])

    def test_parse_multiple(self):
        got = parse_times("Either Nov 30 2pm or Dec 1 10am.",
                          reference=REF)
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0][0], datetime(2026, 11, 30, 14, 0))
        self.assertEqual(got[1][0], datetime(2026, 12, 1, 10, 0))


if __name__ == "__main__":
    unittest.main()
