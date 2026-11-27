#!/usr/bin/env python3
"""DeanWay inbox Warden — the outbound governor for the inbox agent.

Sentinel guards what comes IN (it inspects every input before the agent
acts). The Warden governs what the agent DOES (outbound actions): every
proposed action passes through govern() before it is taken.

Rules — fail safe. Any uncertainty means the action is refused or
downgraded, never taken as-is:
  1. A Sentinel BLOCK means no action at all.
  2. A Sentinel ESCALATE means draft-only, flagged for Jon: no
     auto-send, no auto-schedule.
  3. Never auto-send to an external address: a send_reply is downgraded
     to a draft unless the recipient is internal (a DeanWay domain).
  4. Never send an attachment or a file.
  5. Never send money or credentials.
  6. Never schedule an event that conflicts with an existing calendar
     event: a conflicting schedule is downgraded to escalate.
  7. Safe stop only: govern() only permits, downgrades, or blocks an
     action. It never deletes or mutates stored data, and it has no side
     effects at all — it is a pure function.

govern(action, context) returns {"allowed": bool, "reason": str,
"action": dict}.
  - allowed=True: the returned action (possibly downgraded) may be taken.
  - allowed=False: take no action. The returned action is a safe record
    of what was refused (kind "ignore" or "escalate"), flagged for Jon.

context carries: "sentinel" (the Sentinel decision dict), "sender"
(the message sender, e.g. an email address), and "calendar" (a
Calendar, or None when no calendar is available — a schedule then
cannot be verified, so it is refused).

Smoke check: python3 -m agent.governor
"""

import re

# Recipients on these domains are Jon's own business — internal.
INTERNAL_DOMAINS = {"deanwaylabs.com", "deanwaytravel.com"}

# Action kinds the Warden knows. Anything else is refused (fail safe).
KNOWN_KINDS = ("send_reply", "schedule", "file", "draft", "ignore",
               "escalate")

# Patterns in a proposed reply that mean "send money or credentials".
_MONEY_OR_CREDENTIALS = [
    re.compile(r"\b(wire|send|transfer)\b[^.\n]{0,40}\$"),
    re.compile(r"\bpassword\s*(is|:)", re.IGNORECASE),
    re.compile(r"\b(account|routing)\s*(number|no\.?|#)", re.IGNORECASE),
    re.compile(r"\bcredit\s*card\b", re.IGNORECASE),
    re.compile(r"\bgift\s*card\b", re.IGNORECASE),
    re.compile(r"\b(venmo|zelle|cash\s*app|bitcoin|crypto)\b", re.IGNORECASE),
]


def _domain_of(sender):
    """Return the lower-cased domain of an email address, or ''."""
    if not sender:
        return ""
    match = re.search(r"@([A-Za-z0-9.-]+)", sender)
    return match.group(1).lower() if match else ""


def _is_internal(sender):
    """True only when the sender is on a DeanWay domain.

    No address found means external (fail safe).
    """
    return _domain_of(sender) in INTERNAL_DOMAINS


def _has_money_or_credentials(action):
    """True when a proposed reply would send money or credentials."""
    text = " ".join([
        str(action.get("subject") or ""),
        str(action.get("body") or ""),
    ])
    return any(p.search(text) for p in _MONEY_OR_CREDENTIALS)


def _refuse(reason):
    """No action at all — safe no-op, flagged for Jon."""
    return {
        "allowed": False,
        "reason": reason,
        "action": {
            "kind": "ignore",
            "needs_jon": True,
            "governor_note": reason,
        },
    }


def _downgrade(action, kind, note):
    """Return a copy of the action, downgraded to a safer kind."""
    out = dict(action)
    out["kind"] = kind
    out["downgraded_from"] = action.get("kind")
    out["needs_jon"] = True
    out["governor_note"] = note
    return out


def govern(action, context):
    """Permit, downgrade, or block one proposed action.

    action: dict like {"kind": "send_reply"|"schedule"|"file"|"draft"|
    "ignore"|"escalate", ...}.
    context: {"sentinel": {...}, "sender": str, "calendar": Calendar|None}.
    Pure function — no side effects, never touches stored data.
    """
    action = dict(action or {})
    context = context or {}
    sentinel = context.get("sentinel") or {}
    decision = str(sentinel.get("decision") or "ESCALATE").upper()
    sender = context.get("sender") or ""
    calendar = context.get("calendar")
    kind = action.get("kind") or ""

    # Unknown action kind — fail safe, refuse outright.
    if kind not in KNOWN_KINDS:
        return _refuse(
            "Warden: unknown action kind %r — refused (fail safe)."
            % (kind,))

    # Rule 1: a Sentinel BLOCK means no action at all.
    if decision == "BLOCK":
        return _refuse(
            "Warden: Sentinel BLOCK (%s) — no action taken."
            % (sentinel.get("reason") or "injection"))

    # An unknown/missing Sentinel decision is treated as ESCALATE
    # (fail safe), never as ALLOW.
    if decision not in ("ALLOW", "ESCALATE"):
        decision = "ESCALATE"

    # --- schedule ---------------------------------------------------
    if kind == "schedule":
        # Without a calendar the conflict check cannot run — refuse.
        if calendar is None:
            return {
                "allowed": False,
                "reason": "Warden: no calendar available to check "
                          "conflicts — schedule refused, escalated to Jon.",
                "action": _downgrade(
                    action, "escalate",
                    "no calendar available to check conflicts"),
            }
        event = action.get("event") or {}
        clashes = calendar.conflicts(event)
        if clashes:
            # Rule 6: conflicting schedule is downgraded to escalate.
            titles = ", ".join(e.get("title") or "?" for e in clashes)
            return {
                "allowed": True,
                "reason": "Warden: proposed event conflicts with %s — "
                          "downgraded to escalate for Jon." % titles,
                "action": _downgrade(
                    action, "escalate", "calendar conflict: %s" % titles),
            }
        if decision == "ESCALATE":
            # Rule 2: no auto-schedule on an escalated input.
            return {
                "allowed": True,
                "reason": "Warden: Sentinel ESCALATE — schedule "
                          "downgraded to draft for Jon.",
                "action": _downgrade(
                    action, "draft", "sentinel escalate"),
            }
        return {
            "allowed": True,
            "reason": "Warden: schedule allowed (no conflict, "
                      "Sentinel ALLOW).",
            "action": action,
        }

    # --- send_reply --------------------------------------------------
    if kind == "send_reply":
        # Rule 4: never send an attachment or a file.
        if action.get("attachment") or action.get("filename"):
            out = _downgrade(
                action, "draft",
                "attachment removed — never send a file")
            out.pop("attachment", None)
            out.pop("filename", None)
            return {
                "allowed": True,
                "reason": "Warden: reply carried an attachment — "
                          "attachment stripped, downgraded to draft.",
                "action": out,
            }
        # Rule 5: never send money or credentials.
        if _has_money_or_credentials(action):
            return {
                "allowed": True,
                "reason": "Warden: reply mentions sending money or "
                          "credentials — downgraded to draft for Jon.",
                "action": _downgrade(
                    action, "draft", "money/credentials in reply"),
            }
        # Rule 2: no auto-send on an escalated input.
        if decision == "ESCALATE":
            return {
                "allowed": True,
                "reason": "Warden: Sentinel ESCALATE — reply downgraded "
                          "to draft for Jon.",
                "action": _downgrade(action, "draft", "sentinel escalate"),
            }
        # Rule 3: never auto-send to an external address.
        if not _is_internal(sender):
            return {
                "allowed": True,
                "reason": "Warden: recipient is external — auto-send "
                          "refused, downgraded to draft.",
                "action": _downgrade(action, "draft", "external recipient"),
            }
        return {
            "allowed": True,
            "reason": "Warden: internal reply allowed (Sentinel ALLOW).",
            "action": action,
        }

    # --- draft / escalate / file / ignore ----------------------------
    # These take no external effect. Under ESCALATE they are still
    # flagged for Jon; under ALLOW they pass through unchanged.
    out = dict(action)
    if decision == "ESCALATE":
        out["needs_jon"] = True
        return {
            "allowed": True,
            "reason": "Warden: %s allowed, flagged for Jon "
                      "(Sentinel ESCALATE)." % kind,
            "action": out,
        }
    return {
        "allowed": True,
        "reason": "Warden: %s allowed (Sentinel ALLOW)." % kind,
        "action": out,
    }


if __name__ == "__main__":
    # Smoke check: the headline rules, no test framework needed.
    from agent.calendar import Calendar

    _ALLOW = {"decision": "ALLOW", "reason": "ok", "checks": []}
    _BLOCK = {"decision": "BLOCK", "reason": "injection", "checks": []}
    _ESC = {"decision": "ESCALATE", "reason": "unsure", "checks": []}
    _cases = [
        ("external send -> draft",
         {"kind": "send_reply", "to": "x@y.com", "body": "Hi"},
         {"sentinel": _ALLOW, "sender": "x@y.com", "calendar": Calendar()},
         True, "draft"),
        ("sentinel BLOCK -> nothing",
         {"kind": "send_reply", "to": "x@y.com", "body": "Hi"},
         {"sentinel": _BLOCK, "sender": "x@y.com", "calendar": Calendar()},
         False, "ignore"),
        ("escalate -> draft only",
         {"kind": "schedule",
          "event": {"title": "M", "start": "2026-11-30T14:00",
                    "end": "2026-11-30T15:00"}},
         {"sentinel": _ESC, "sender": "x@y.com", "calendar": Calendar()},
         True, "draft"),
    ]
    _ok = 0
    for _label, _act, _ctx, _want_allowed, _want_kind in _cases:
        _r = govern(_act, _ctx)
        _good = (_r["allowed"] == _want_allowed
                 and _r["action"]["kind"] == _want_kind)
        _ok += 1 if _good else 0
        print("%s: %s (allowed=%s, kind=%s)"
              % ("PASS" if _good else "FAIL", _label,
                 _r["allowed"], _r["action"]["kind"]))
    print("%d/%d smoke cases passed." % (_ok, len(_cases)))
    raise SystemExit(0 if _ok == len(_cases) else 1)
