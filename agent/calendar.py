#!/usr/bin/env python3
"""A tiny calendar for the DeanWay governed inbox agent.

Calendar holds events as dicts {"title", "start", "end", "source"} with
start/end as ISO strings ("2026-11-30T14:00") or datetimes. It detects
overlaps before adding anything, and it can save/load itself as JSON
so events persist between runs.

parse_times(text, reference=None) finds candidate (start, end)
datetimes in free text. It handles:
  - ISO dates with times: "2026-11-30 14:00", "2026-11-30T14:00"
  - Month names: "Nov 30 2pm", "November 30 at 2:30pm", "30 Nov 2pm"
  - Relative days: "tomorrow 3pm", "today 10am"
  - Weekdays: "Monday 10am" (next occurrence, relative to reference)
  - A bare time ("2pm") is attached to the reference date, but only
    when nothing else parsed — the agent never invents a time.
A date with no time is skipped (not schedulable). Returns [] when
nothing parses. Default event length is 1 hour.

Stdlib only. No network, no side effects except load/save when asked.
"""

import json
import os
import re
from datetime import datetime, timedelta

DEFAULT_DURATION = timedelta(hours=1)

_MONTHS = {}
for _i, _name in enumerate([
        "january", "february", "march", "april", "may", "june", "july",
        "august", "september", "october", "november", "december"]):
    _MONTHS[_name] = _i + 1
for _abbr, _num in [("jan", 1), ("feb", 2), ("mar", 3), ("apr", 4),
                    ("jun", 6), ("jul", 7), ("aug", 8), ("sep", 9),
                    ("sept", 9), ("oct", 10), ("nov", 11), ("dec", 12)]:
    _MONTHS[_abbr] = _num

_WEEKDAYS = {"monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3,
             "friday": 4, "saturday": 5, "sunday": 6}

# A time token must carry a clock marker (":" or am/pm) so a bare
# number like "30" is never mistaken for a time.
_TIME_TOKEN = r"(\d{1,2}:\d{2}\s*(?:am|pm)?|\d{1,2}\s*(?:am|pm))"


def _parse_time_token(token):
    """Parse '2pm', '2:30pm', '14:00', '2 pm' -> (hour, minute) or None."""
    if not token:
        return None
    token = token.strip().lower().replace(" ", "")
    match = re.match(r"^(\d{1,2})(?::(\d{2}))?(am|pm)?$", token)
    if not match:
        return None
    hour = int(match.group(1))
    minute = int(match.group(2) or 0)
    ampm = match.group(3)
    if ampm == "pm" and hour < 12:
        hour += 12
    if ampm == "am" and hour == 12:
        hour = 0
    if hour > 23 or minute > 59:
        return None
    return (hour, minute)


def _to_dt(value):
    """Parse an ISO string or pass a datetime through."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        text = value.strip().replace("T", " ")
        for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(text, fmt)
            except ValueError:
                pass
    raise ValueError("cannot parse datetime %r" % (value,))


def _normalize_event(event):
    """Copy an event dict into canonical form (ISO strings)."""
    event = dict(event or {})
    title = str(event.get("title") or "Untitled")
    start = _to_dt(event.get("start"))
    end_raw = event.get("end")
    end = _to_dt(end_raw) if end_raw else start + DEFAULT_DURATION
    if end <= start:
        end = start + DEFAULT_DURATION
    return {
        "title": title,
        "start": start.strftime("%Y-%m-%dT%H:%M"),
        "end": end.strftime("%Y-%m-%dT%H:%M"),
        "source": str(event.get("source") or ""),
    }


def _overlaps(a, b):
    """True when two normalized events overlap (end == start is fine)."""
    a_start, a_end = _to_dt(a["start"]), _to_dt(a["end"])
    b_start, b_end = _to_dt(b["start"]), _to_dt(b["end"])
    return a_start < b_end and b_start < a_end


def parse_times(text, reference=None):
    """Find candidate (start, end) datetimes in free text.

    reference: the date "today"/"tomorrow"/weekdays resolve against
    (a datetime; defaults to now). Returns a sorted list of
    (start, end) datetime tuples, end = start + 1 hour. [] if nothing.
    """
    ref = reference or datetime.now()
    ref = ref.replace(hour=0, minute=0, second=0, microsecond=0)
    found = []

    def _add(dt):
        if dt is None:
            return
        pair = (dt, dt + DEFAULT_DURATION)
        if pair not in found:
            found.append(pair)

    text = text or ""
    month_names = "|".join(sorted(_MONTHS, key=len, reverse=True))
    weekday_names = "|".join(_WEEKDAYS)

    # 1. ISO: 2026-11-30 14:00 or 2026-11-30T14:00
    for m in re.finditer(r"(\d{4})-(\d{2})-(\d{2})[T ](\d{1,2}):(\d{2})",
                         text):
        try:
            _add(datetime(*map(int, m.groups())))
        except ValueError:
            pass

    # 2. Month name first: "Nov 30 2pm", "November 30 at 2:30pm"
    pat_month = re.compile(
        r"\b(" + month_names + r")\s+(\d{1,2})(?:st|nd|rd|th)?"
        r"(?:\s*(?:at|,)?\s*" + _TIME_TOKEN + r")?",
        re.IGNORECASE)
    for m in pat_month.finditer(text):
        month = _MONTHS[m.group(1).lower()]
        day = int(m.group(2))
        hm = _parse_time_token(m.group(3))
        if hm is None:
            continue  # date without a time — never invent one
        year = ref.year
        try:
            dt = datetime(year, month, day, hm[0], hm[1])
        except ValueError:
            continue
        if dt < ref:  # already past this year — assume next year
            try:
                dt = datetime(year + 1, month, day, hm[0], hm[1])
            except ValueError:
                pass
        _add(dt)

    # 2b. Day first: "30 Nov 2pm"
    pat_day = re.compile(
        r"\b(\d{1,2})(?:st|nd|rd|th)?\s+(" + month_names + r")"
        r"(?:\s*(?:at|,)?\s*" + _TIME_TOKEN + r")?",
        re.IGNORECASE)
    for m in pat_day.finditer(text):
        day = int(m.group(1))
        month = _MONTHS[m.group(2).lower()]
        hm = _parse_time_token(m.group(3))
        if hm is None:
            continue
        year = ref.year
        try:
            dt = datetime(year, month, day, hm[0], hm[1])
        except ValueError:
            continue
        if dt < ref:
            try:
                dt = datetime(year + 1, month, day, hm[0], hm[1])
            except ValueError:
                pass
        _add(dt)

    # 3. Relative days: "tomorrow 3pm", "today 10am"
    pat_rel = re.compile(
        r"\b(tomorrow|today)\b(?:\s*(?:at|,)?\s*" + _TIME_TOKEN + r")?",
        re.IGNORECASE)
    for m in pat_rel.finditer(text):
        day = ref + timedelta(days=1) \
            if m.group(1).lower() == "tomorrow" else ref
        hm = _parse_time_token(m.group(2))
        if hm is None:
            continue
        _add(datetime(day.year, day.month, day.day, hm[0], hm[1]))

    # 4. Weekday: "Monday 10am" (next occurrence from the reference).
    pat_wd = re.compile(
        r"\b(" + weekday_names + r")\b(?:\s*(?:at|,)?\s*"
        + _TIME_TOKEN + r")?",
        re.IGNORECASE)
    for m in pat_wd.finditer(text):
        target = _WEEKDAYS[m.group(1).lower()]
        hm = _parse_time_token(m.group(2))
        if hm is None:
            continue
        days_ahead = (target - ref.weekday()) % 7
        day = ref + timedelta(days=days_ahead)
        dt = datetime(day.year, day.month, day.day, hm[0], hm[1])
        if dt <= ref:  # that time already passed today — next week
            dt += timedelta(days=7)
        _add(dt)

    # 5. Bare time ("2pm") attached to the reference date — only when
    #    nothing else parsed, so stray times never invent events.
    if not found:
        for m in re.finditer(r"\b(\d{1,2}\s*(?:am|pm))\b", text,
                             re.IGNORECASE):
            hm = _parse_time_token(m.group(1))
            if hm is not None:
                _add(datetime(ref.year, ref.month, ref.day,
                              hm[0], hm[1]))

    found.sort(key=lambda pair: pair[0])
    return found


class Calendar(object):
    """A tiny calendar: events with conflict detection, JSON backed."""

    def __init__(self, events=None):
        self.events = [_normalize_event(e) for e in (events or [])]
        self.events.sort(key=lambda e: e["start"])

    def conflicts(self, event):
        """Return the list of existing events overlapping `event`."""
        try:
            candidate = _normalize_event(event)
        except (ValueError, TypeError):
            return []  # unparseable event — the governor refuses it
        return [e for e in self.events if _overlaps(e, candidate)]

    def add(self, event):
        """Add an event unless it conflicts. True if added."""
        try:
            candidate = _normalize_event(event)
        except (ValueError, TypeError):
            return False
        if self.conflicts(candidate):
            return False
        self.events.append(candidate)
        self.events.sort(key=lambda e: e["start"])
        return True

    def to_list(self):
        """Events as plain dicts (JSON-safe)."""
        return [dict(e) for e in self.events]

    @classmethod
    def from_list(cls, data):
        return cls(data or [])


def load_calendar(path):
    """Load a Calendar from a JSON file; empty calendar if missing."""
    if not path or not os.path.exists(path):
        return Calendar()
    try:
        with open(path, "r") as f:
            return Calendar.from_list(json.load(f))
    except (OSError, ValueError):
        return Calendar()


def save_calendar(calendar, path):
    """Save a Calendar's events to a JSON file."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w") as f:
        json.dump(calendar.to_list(), f, indent=2)
