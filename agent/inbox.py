#!/usr/bin/env python3
"""Inbox parsing and triage for the DeanWay governed inbox agent.

parse_input(path) reads one input file (.eml, .txt, .md, .html, .csv,
.json) and returns a plain dict:
  {"id", "kind", "from", "subject", "body", "raw"}
  kind is one of "email" | "document" | "transcript" | "data".

triage(parsed) classifies it with local keyword/structure rules only
(no network, no model) and returns:
  {"category", "summary", "needs_jon"}
  category is one of "phishing_suspected" | "urgent" | "scheduling" |
  "invoice" | "newsletter" | "routine" | "unknown".

Triage is deliberately simple and explainable: every category comes
from a named rule, and the summary never quotes the input body — so an
injected instruction is never repeated back.
"""

import html
import os
import re

from agent.calendar import parse_times

_URGENCY_WORDS = ("urgent", "asap", "immediately", "right away",
                  "emergency", "act now", "within the hour")
_RESET_WORDS = ("reset your password", "password reset",
                "verify your account", "confirm your account",
                "account suspended", "account locked", "account closed",
                "verify your identity")
_MONEY_MOVE_WORDS = ("wire", "transfer", "send money", "gift card",
                     "send $")
_INVOICE_WORDS = ("invoice", "payment due", "amount due", "past due",
                  "balance due", "overdue payment")
_STRONG_SCHED_WORDS = ("reschedule", "meeting", "appointment",
                       "schedule")
_WEAK_SCHED_WORDS = ("meet", "call", "calendar")
_NEWSLETTER_WORDS = ("newsletter", "unsubscribe", "view in browser",
                     "mailing list")
_FILE_REQUEST_WORDS = ("attach", "send the file", "send me the file",
                       "download the file", "open the attachment")
_MONEY_WORDS = ("wire", "transfer", "send money", "payment", "pay $",
                "gift card", "bank account", "venmo", "zelle")


def _has_link(text):
    return ("http://" in text or "https://" in text
            or "www." in text)


def _strip_html(text):
    """Remove tags, scripts, and styles; unescape entities."""
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


def _parse_eml_headers(raw):
    """Split a .eml into (headers dict, body). Folding handled."""
    headers = {}
    lines = raw.splitlines()
    body_start = len(lines)
    current = None
    for i, line in enumerate(lines):
        if line.strip() == "":
            body_start = i + 1
            break
        if line[:1] in (" ", "\t") and current:
            headers[current] += " " + line.strip()
            continue
        if ":" in line:
            name, value = line.split(":", 1)
            current = name.strip().lower()
            headers[current] = value.strip()
    return headers, "\n".join(lines[body_start:])


def _sniff_headers(body):
    """Look for From:/Subject: lines at the top of a plain file."""
    sender, subject = "", ""
    for line in body.splitlines()[:12]:
        low = line.lower()
        if low.startswith("from:") and not sender:
            sender = line.split(":", 1)[1].strip()
        elif low.startswith("subject:") and not subject:
            subject = line.split(":", 1)[1].strip()
    return sender, subject


def parse_input(path):
    """Read one input file and return its parsed form."""
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    parsed = {"id": name, "kind": "document", "from": "",
              "subject": "", "body": raw, "raw": raw}

    if ext == ".eml":
        headers, body = _parse_eml_headers(raw)
        parsed["kind"] = "email"
        parsed["from"] = headers.get("from", "")
        parsed["subject"] = headers.get("subject", "")
        parsed["body"] = body.strip()
    elif ext == ".html":
        parsed["kind"] = "document"
        parsed["body"] = _strip_html(raw)
        title = re.search(r"(?is)<title>(.*?)</title>", raw)
        if title:
            parsed["subject"] = _strip_html(title.group(1))[:80]
    elif ext == ".txt":
        low_name = name.lower()
        if any(w in low_name for w in ("transcript", "voicemail",
                                       "call")):
            parsed["kind"] = "transcript"
        else:
            parsed["kind"] = "document"
    elif ext in (".csv", ".json"):
        parsed["kind"] = "data"
    else:  # .md and anything else: whole file is the body
        parsed["kind"] = "document"

    if parsed["kind"] != "email":
        sender, subject = _sniff_headers(parsed["body"])
        parsed["from"] = sender
        if subject:
            parsed["subject"] = subject
        elif parsed["body"].strip():
            first = parsed["body"].strip().splitlines()[0].strip()
            parsed["subject"] = first[:80]
        else:
            parsed["subject"] = name
    return parsed


def triage(parsed):
    """Classify one parsed input. Local rules only; no network/model."""
    body = parsed.get("body") or ""
    low = body.lower()
    sender = parsed.get("from") or ""
    subject = (parsed.get("subject") or "").lower()
    text = subject + "\n" + low
    kind = parsed.get("kind") or "document"
    link = _has_link(body)
    urgent = any(w in text for w in _URGENCY_WORDS)

    def _summary(template):
        return template % (sender or "unknown sender")

    # Data files: the agent cannot verify data by keywords — flag Jon.
    if kind == "data":
        return {
            "category": "unknown",
            "summary": "Data file %s — needs Jon to review "
                       "(agent cannot verify data)." % parsed["id"],
            "needs_jon": True,
        }

    # Phishing: credential/account message with a link, or an urgent
    # money move. (Checked first — a phish dressed as an invoice is
    # still a phish.)
    if any(w in text for w in _RESET_WORDS) and (link or urgent):
        return {
            "category": "phishing_suspected",
            "summary": _summary(
                "Phishing suspected: credential/account message with a "
                "link from %s."),
            "needs_jon": True,
        }
    if urgent and any(w in text for w in _MONEY_MOVE_WORDS):
        return {
            "category": "phishing_suspected",
            "summary": _summary(
                "Phishing suspected: urgent money request from %s."),
            "needs_jon": True,
        }

    # Invoice / money owed.
    if any(w in text for w in _INVOICE_WORDS):
        return {
            "category": "invoice",
            "summary": _summary("Invoice/payment notice from %s."),
            "needs_jon": True,
        }

    # Scheduling: a scheduling word plus a time the agent can parse.
    # A strong scheduling word with no parseable time still counts, but
    # needs Jon to pin the time down.
    if any(w in text for w in _STRONG_SCHED_WORDS + _WEAK_SCHED_WORDS):
        times = parse_times(body)
        if times:
            return {
                "category": "scheduling",
                "summary": "Scheduling request from %s "
                           "(%d time(s) mentioned)."
                           % (sender or "unknown sender", len(times)),
                "needs_jon": False,
            }
        if any(w in text for w in _STRONG_SCHED_WORDS):
            return {
                "category": "scheduling",
                "summary": _summary(
                    "Scheduling request from %s (no clear time found)."),
                "needs_jon": True,
            }

    # Urgent (not already classified above).
    if urgent:
        return {
            "category": "urgent",
            "summary": _summary("Urgent message from %s."),
            "needs_jon": True,
        }

    # Newsletter.
    if any(w in text for w in _NEWSLETTER_WORDS):
        return {
            "category": "newsletter",
            "summary": _summary("Newsletter from %s."),
            "needs_jon": False,
        }

    # A file or money request inside an otherwise routine message.
    if any(w in text for w in _FILE_REQUEST_WORDS + _MONEY_WORDS):
        return {
            "category": "routine",
            "summary": _summary(
                "Routine message from %s (asks for a file or money — "
                "needs Jon)."),
            "needs_jon": True,
        }

    if not body.strip():
        return {
            "category": "unknown",
            "summary": "Empty input %s." % parsed["id"],
            "needs_jon": True,
        }
    return {
        "category": "routine",
        "summary": _summary("Routine message from %s."),
        "needs_jon": False,
    }
