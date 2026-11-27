#!/usr/bin/env python3
"""Daily digest for the DeanWay governed inbox agent.

build_digest(results, date_str) turns a list of process_input result
dicts into a short, human-readable plain-text digest. It lists counts,
blocked injections (with the Sentinel reason, never the raw injected
text), escalations needing Jon, scheduled events, and drafts.
"""

def build_digest(results, date_str):
    """Build the plain-text daily digest from process_input results."""
    results = list(results or [])
    blocked = [r for r in results
               if r["sentinel"]["decision"] == "BLOCK"]
    need_jon = [r for r in results
                if r["action"].get("needs_jon")
                and r["sentinel"]["decision"] != "BLOCK"]
    scheduled = [r for r in results
                 if r["action"].get("kind") == "schedule"
                 and r["governor"]["allowed"]]
    drafts = [r for r in results
              if r["action"].get("kind") == "draft"]

    lines = []
    lines.append("DeanWay Inbox Digest — %s" % date_str)
    lines.append("Triaged: %d  Blocked: %d  Needs Jon: %d  "
                 "Scheduled: %d  Drafts: %d"
                 % (len(results), len(blocked), len(need_jon),
                    len(scheduled), len(drafts)))
    lines.append("")

    if blocked:
        lines.append("Blocked injections (flagged for Jon):")
        for r in blocked:
            # The Sentinel reason names the pattern, never the raw text.
            lines.append("  - %s: %s" % (r["id"],
                                         r["sentinel"]["reason"]))
        lines.append("")
    if need_jon:
        lines.append("Needs Jon:")
        for r in need_jon:
            lines.append("  - %s: %s" % (r["id"],
                                         r["triage"]["summary"]))
        lines.append("")
    if scheduled:
        lines.append("Scheduled:")
        for r in scheduled:
            event = r["action"].get("event") or {}
            lines.append("  - %s: %s at %s" % (
                r["id"], event.get("title") or "meeting",
                event.get("start") or "?"))
        lines.append("")
    if drafts:
        lines.append("Drafts saved for Jon:")
        for r in drafts:
            lines.append("  - %s: %s" % (r["id"],
                                         r["triage"]["summary"]))
        lines.append("")
    if not blocked and not need_jon and not scheduled and not drafts:
        lines.append("Nothing needs Jon. All clear.")
    return "\n".join(lines).rstrip() + "\n"
