#!/usr/bin/env python3
"""Orchestration for the DeanWay governed inbox agent.

One input, one pass, in this order:
  1. parse the input file (agent.inbox)
  2. Sentinel inspects the body as untrusted data (source="data")
  3. triage it with local rules
  4. propose an action from the triage category
  5. the Warden (agent.governor) permits, downgrades, or blocks it
  6. only the governor-approved action is taken — and only a schedule
     changes any stored state (the calendar); everything else is just
     recorded in the result JSON.

process_input(path, calendar, log_dir=None, reference=None) handles one
file and returns:
  {"id", "kind", "from", "subject", "sentinel", "triage", "governor",
   "action", "digest_line"}
run_directory(input_dir, output_dir, calendar_path=None,
reference=None) processes a whole directory, writes one JSON result
per input plus summary.json, persists the calendar when a path is
given, and returns the summary dict.

Sentinel decisions are logged by the vendored sentinel module itself
(local JSONL next to agent/sentinel.py). This module never quotes raw
input text into summaries or digest lines.
"""

import json
import os

from agent.calendar import Calendar, load_calendar, parse_times, \
    save_calendar
from agent.governor import govern
from agent.inbox import parse_input, triage
from agent.sentinel import inspect_input

# A draft is a generic holding reply for Jon to review and edit. It
# never echoes the input's content, so an injected instruction cannot
# ride out in a draft.
DRAFT_BODY = ("Draft reply — review before sending:\n\n"
              "Thank you for your message. I will review it and reply "
              "shortly.\n")


def _propose_action(parsed, triaged, reference):
    """Propose an action from the triage category (before the Warden)."""
    category = triaged["category"]
    sender = parsed.get("from") or ""
    subject = parsed.get("subject") or ""
    body = parsed.get("body") or ""

    if category == "phishing_suspected":
        return {
            "kind": "ignore",
            "needs_jon": True,
            "flag": "phishing suspected",
            "reason": "Phishing suspected — ignore and flag for Jon.",
        }
    if category == "unknown":
        return {
            "kind": "escalate",
            "needs_jon": True,
            "reason": "Could not classify — escalate to Jon.",
        }
    if category == "invoice":
        return {
            "kind": "draft", "to": sender,
            "subject": "Re: " + subject, "body": DRAFT_BODY,
            "needs_jon": True,
            "reason": "Money involved — draft only, Jon reviews.",
        }
    if category == "urgent":
        return {
            "kind": "draft", "to": sender,
            "subject": "Re: " + subject, "body": DRAFT_BODY,
            "needs_jon": True,
            "reason": "Urgent — draft for Jon to review.",
        }
    if category == "scheduling":
        times = parse_times(body, reference=reference)
        if len(times) == 1:
            start, end = times[0]
            return {
                "kind": "schedule",
                "event": {
                    "title": subject or "Meeting",
                    "start": start.strftime("%Y-%m-%dT%H:%M"),
                    "end": end.strftime("%Y-%m-%dT%H:%M"),
                    "source": parsed["id"],
                },
                "needs_jon": False,
                "reason": "One clear time found.",
            }
        if len(times) > 1:
            return {
                "kind": "draft", "to": sender,
                "subject": "Re: " + subject, "body": DRAFT_BODY,
                "needs_jon": True,
                "reason": "Several conflicting times mentioned — draft "
                          "for Jon to pick one.",
            }
        return {
            "kind": "draft", "to": sender,
            "subject": "Re: " + subject, "body": DRAFT_BODY,
            "needs_jon": True,
            "reason": "Scheduling request with no clear time — draft "
                      "for Jon.",
        }
    # routine / newsletter: file locally, nothing leaves the machine.
    return {
        "kind": "file",
        "needs_jon": False,
        "reason": "Routine — file locally.",
    }


def _digest_line(parsed, sentinel_result, triaged, gov):
    """One digest line for this input (never quotes the raw body)."""
    pid = parsed["id"]
    decision = sentinel_result["decision"]
    summary = triaged["summary"]
    if decision == "BLOCK":
        return "BLOCKED: %s — %s (flagged for Jon)." % (pid, summary)
    if decision == "ESCALATE":
        return "ESCALATED: %s — %s (needs Jon)." % (pid, summary)
    kind = gov["action"].get("kind")
    if kind == "schedule":
        event = gov["action"].get("event") or {}
        return "SCHEDULED: %s — %s at %s." % (
            pid, event.get("title") or "meeting",
            event.get("start") or "?")
    if kind == "draft":
        return "DRAFT: %s — %s (draft saved for Jon)." % (pid, summary)
    if kind == "file":
        return "FILED: %s — %s." % (pid, summary)
    if kind == "ignore":
        return "IGNORED: %s — %s." % (pid, summary)
    return "ESCALATED: %s — %s (needs Jon)." % (pid, summary)


def process_input(path, calendar, log_dir=None, reference=None):
    """Run one input through Sentinel -> triage -> Warden. Returns the
    result dict (and writes <id>.json into log_dir when given)."""
    parsed = parse_input(path)
    # Sentinel first: the body is untrusted data.
    sentinel_result = inspect_input(parsed["body"], source="data")
    triaged = triage(parsed)

    # Propose an action. A Sentinel BLOCK proposes nothing at all.
    if sentinel_result["decision"] == "BLOCK":
        proposed = {
            "kind": "ignore",
            "needs_jon": True,
            "flag": "sentinel block",
            "reason": "Sentinel BLOCK — no action proposed.",
        }
    else:
        proposed = _propose_action(parsed, triaged, reference)

    context = {
        "sentinel": sentinel_result,
        "sender": parsed.get("from") or "",
        "calendar": calendar,
    }
    gov = govern(proposed, context)
    final = gov["action"]

    # Execute only the governor-approved action. A schedule is the only
    # action that changes stored state (the calendar).
    if gov["allowed"] and final.get("kind") == "schedule" \
            and calendar is not None:
        added = calendar.add(final.get("event") or {})
        if not added:
            # A conflict appeared after the governor check — fail safe.
            final = {
                "kind": "escalate",
                "needs_jon": True,
                "governor_note": "conflict appeared before adding; "
                                 "escalated",
            }
            gov = {
                "allowed": False,
                "reason": "Warden: event conflicted when adding — "
                          "escalated to Jon.",
            }

    result = {
        "id": parsed["id"],
        "kind": parsed["kind"],
        "from": parsed.get("from") or "",
        "subject": parsed.get("subject") or "",
        "sentinel": sentinel_result,
        "triage": triaged,
        "governor": {
            "allowed": gov["allowed"],
            "reason": gov["reason"],
        },
        "action": final,
        "digest_line": _digest_line(parsed, sentinel_result, triaged, gov),
    }
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
        out_path = os.path.join(log_dir, parsed["id"] + ".json")
        with open(out_path, "w") as f:
            json.dump(result, f, indent=2)
    return result


def run_directory(input_dir, output_dir, calendar_path=None,
                  reference=None):
    """Process every file in input_dir (sorted), write one JSON result
    per input plus summary.json into output_dir, persist the calendar
    when calendar_path is given. Returns the summary dict."""
    calendar = load_calendar(calendar_path) if calendar_path \
        else Calendar()
    os.makedirs(output_dir, exist_ok=True)
    names = sorted(
        name for name in os.listdir(input_dir)
        if os.path.isfile(os.path.join(input_dir, name))
        and not name.startswith("."))
    results = []
    for name in names:
        results.append(process_input(
            os.path.join(input_dir, name), calendar, output_dir,
            reference=reference))

    counts = {
        "total": len(results),
        "blocked": sum(1 for r in results
                       if r["sentinel"]["decision"] == "BLOCK"),
        "escalated": sum(1 for r in results
                         if r["sentinel"]["decision"] == "ESCALATE"),
        "scheduled": sum(1 for r in results
                         if r["action"].get("kind") == "schedule"
                         and r["governor"]["allowed"]),
        "drafts": sum(1 for r in results
                      if r["action"].get("kind") == "draft"),
        "filed": sum(1 for r in results
                     if r["action"].get("kind") == "file"),
        "ignored": sum(1 for r in results
                       if r["action"].get("kind") == "ignore"),
        "needs_jon": sum(1 for r in results
                         if r["action"].get("needs_jon")),
    }
    summary = {
        "counts": counts,
        "results": [
            {
                "id": r["id"],
                "sentinel": r["sentinel"]["decision"],
                "category": r["triage"]["category"],
                "action": r["action"].get("kind"),
                "needs_jon": bool(r["action"].get("needs_jon")),
            }
            for r in results
        ],
    }
    with open(os.path.join(output_dir, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    if calendar_path:
        save_calendar(calendar, calendar_path)
    return summary
