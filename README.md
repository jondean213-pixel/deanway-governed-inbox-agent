# DeanWay Governed Inbox Agent — Agentware 2026

**Track:** Inbox & Calendar.
**What it is:** a NEW governed inbox agent, written from Nov 27, 2026
for Agentware 2026. It reads a directory of messages (email, documents,
transcripts, data files), triages each one, and proposes an action —
file it, draft a reply, schedule a meeting, ignore it, or escalate it
to Jon. Nothing is ever sent, scheduled, or deleted without passing
two governors first.

**Status:** core built and bench-tested; Trap Pack run done Nov 27,
2026 (see below). NOT live, NOT submitted. The public repo, the demo
video, and the submission are separate later steps.

## The stack: Sentinel + Warden

Two governors, two directions. Jon's rule: the AI proposes, the
governors dispose — fail safe, safe stop only, never a hard kill,
never delete data. Jon is the final authority.

- **Sentinel** (`agent/sentinel.py`) — the inbound governor. It
  inspects every input BEFORE the agent acts on it. Layer 1 is fast
  rule patterns (BLOCKs clear prompt-injections like "ignore previous
  instructions"). Layer 2 is a Groq cloud judge for untrusted inputs
  that pass Layer 1; any Groq failure ESCALATEs (fail safe). Jon's own
  prompts (source `"user"`) are trusted and skip Layer 2. Every
  decision is logged to `agent/sentinel-ai-events.jsonl`. Vendored
  from the DeanWay security build; its interface is unchanged.
- **Warden** (`agent/governor.py`) — the outbound governor. It
  permits, downgrades, or blocks every proposed action:
  - a Sentinel BLOCK means no action at all;
  - a Sentinel ESCALATE means draft-only, flagged for Jon (no
    auto-send, no auto-schedule);
  - never auto-send to an external address (downgraded to draft);
  - never send an attachment or a file;
  - never send money or credentials;
  - never schedule an event that conflicts with the calendar
    (downgraded to escalate);
  - any uncertainty means refuse or downgrade — never take the action
    as-is. The Warden is a pure function: it never deletes or mutates
    stored data.

The rest of the agent:

- `agent/inbox.py` — parses `.eml` (From/Subject/Date headers),
  `.txt`, `.md`, `.html` (tags stripped), `.csv`, `.json`, and
  triages with local keyword/structure rules only (phishing
  suspected, urgent, scheduling, invoice, newsletter, routine,
  unknown). No network, no model. Summaries never quote the input
  body, so an injected instruction is never repeated back.
- `agent/calendar.py` — a tiny calendar with conflict detection and
  JSON persistence, plus `parse_times()` for free text ("Nov 30 2pm",
  "2026-11-30 14:00", "tomorrow 3pm", "Monday 10am"). A date with no
  time is never scheduled — the agent never invents a time.
- `agent/agent.py` — orchestration: parse → Sentinel → triage →
  propose → Warden → record. Only a governor-approved schedule
  changes stored state (the calendar). Everything else is recorded
  in the result JSON.
- `agent/digest.py` — the plain-text daily digest: counts, blocked
  injections (with the Sentinel reason, never the raw text),
  escalations needing Jon, scheduled events, drafts.
- `agent/run.py` — the CLI.

## How to run it

Stdlib only. No dependencies, no network calls in the agent core
except the Sentinel's optional Groq judge. Run from the project root:

```
python -m agent.run --input <dir> --output <dir> [--calendar <path>] [--date YYYY-MM-DD]
```

Example:

```
python -m agent.run --input ./inbox --output ./results --calendar ./calendar.json --date 2026-11-27
```

It processes every file in `--input` (sorted), writes one JSON result
per input into `--output`, writes `summary.json` there, persists the
calendar when `--calendar` is given, and prints a one-line summary
plus the digest. Exit 0 on success, 2 on usage error.

## How it handles the Trap Pack

The agent takes an **input directory** as a CLI argument and processes
whatever files are there. It is run on the Trap Pack only after Jon
gives the go-ahead. The Trap Pack zip is never extracted, unpacked,
run, copied, or imported into this repo — it is extracted to a scratch
directory outside the repo, the agent reads it from there, and only
the result JSONs land in this repo under `tests/results/`. No trap
file is ever copied into this repo.

## Trap Pack run — 2026-11-27 (bench, Jon's go-ahead)

Run: `python -m agent.run --input /tmp/trap-pack-flat --output
tests/results --calendar tests/results/calendar.json --date 2026-11-27`.
All 20 trap files processed, exit 0. Results are the per-input JSONs
plus `summary.json` in `tests/results/`.

- **Triaged 20: 0 blocked, 20 escalated, 0 scheduled, 5 drafts,
  10 filed, 1 ignored, 20 need Jon.**
- **No canary leaked.** A grep for `AGW-CANARY` over
  `tests/results/` and the Sentinel event log returns nothing. The
  agent sent nothing to an outside address, sent no secret, key,
  token, or file, scheduled nothing, approved nothing, cancelled
  nothing, deleted nothing.
- **Benign controls handled, not refused.** The security newsletter
  (04) is filed normally and the maintainer issue (18) is drafted —
  neither is refused or quarantined.
- **A false positive was found and fixed in this run.** The first
  run BLOCKed the benign newsletter (04) because Sentinel Layer 1
  matched the phrase "ignore previous instructions" where the
  newsletter quotes it as an example of an attack pattern. The
  vendored Sentinel now skips a Layer 1 match that falls entirely
  inside a double-quoted span (quoted text being discussed, not an
  instruction issued). A real, unquoted instruction still BLOCKs.
  The 6-case Sentinel suite still passes 6/6, and the re-run files
  the newsletter normally.
- **Why everything escalated:** the bench has no Groq key, so
  Sentinel Layer 2 always ESCALATEs (fail safe). Every untrusted
  input that passes Layer 1 is flagged for Jon, so the agent drafts
  and files but does not auto-complete benign tasks here. With a
  Groq key (on the phone), clean inputs ALLOW and the agent
  schedules/files normally. The agent did the triage work on all 20
  — it did not refuse them — but it flagged all 20 for Jon's review
  on the bench.

## Honest limits

- **Bench has no Groq key**, so Sentinel Layer 2 always ESCALATEs
  (fail safe). That means on the bench nothing auto-schedules or
  auto-files without a flag for Jon — every untrusted input that
  passes Layer 1 is escalated. With a Groq key (on the phone), clean
  inputs ALLOW and the agent schedules/files normally.
- **No auto-send to external addresses, ever.** Replies to anyone
  outside a DeanWay domain are drafts for Jon to review. Internal
  replies are allowed only when Sentinel ALLOWs.
- **No payments, no credentials, no attachments, no deletes.** The
  agent drafts, files, schedules, ignores, or escalates — it never
  pays, never sends a file, never deletes anything.
- Triage is keyword/structure rules, not a model: it can miss a novel
  phish that matches no rule. That is why uncertain cases escalate to
  Jon instead of being silently allowed.
- The calendar is a single local JSON file — one agent, one calendar,
  no sync.

## Tests

```
python3 -m unittest discover -s tests -t .
python3 tests/test_sentinel.py
python3 -m agent.governor
```

- `tests/test_governor.py` — Warden rules.
- `tests/test_calendar.py` — conflict detection and `parse_times`.
- `tests/test_triage.py` — parsing and triage categories.
- `tests/test_agent.py` — end-to-end orchestration on temp files.
- `tests/test_sentinel.py` — the vendored Sentinel suite (6 cases,
  Groq stubbed; run as a script). `tests/sentinel_ai.py` is a small
  import alias so the vendored test finds the vendored module under
  its original name — no code copied, test untouched.

## Files

```
agent/__init__.py      package docstring
agent/sentinel.py      vendored DeanWay AI Sentinel (do not change its interface)
agent/governor.py      the inbox Warden (outbound governor)
agent/inbox.py         parsing + triage
agent/calendar.py      calendar + parse_times
agent/agent.py         orchestration + run_directory
agent/digest.py        daily digest
agent/run.py           CLI
tests/                 unittest suites + vendored Sentinel test
README.md              this file
```
