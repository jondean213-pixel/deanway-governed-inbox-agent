"""DeanWay governed inbox agent (Agentware 2026, Inbox & Calendar track).

A NEW agent, built from Nov 27, 2026. Stdlib only.

  agent.sentinel  — inbound governor: inspects every input BEFORE the
                    agent acts (vendored DeanWay AI Sentinel).
  agent.governor  — outbound governor (the inbox Warden): permits,
                    downgrades, or blocks every proposed action.
  agent.inbox     — email/input parsing and triage (local rules only).
  agent.calendar  — a tiny calendar with conflict detection.
  agent.agent     — orchestration: parse -> Sentinel -> triage ->
                    propose -> Warden -> record.
  agent.digest    — the plain-text daily digest.
  agent.run       — CLI: python -m agent.run --input <dir> --output <dir>

Fail safe, safe stop only, never a hard kill, never delete data.
Jon is the final authority.
"""
