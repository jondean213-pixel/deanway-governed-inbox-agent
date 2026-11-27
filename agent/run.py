#!/usr/bin/env python3
"""CLI for the DeanWay governed inbox agent.

Usage:
  python -m agent.run --input <dir> --output <dir> [--calendar <path>]
                      [--date YYYY-MM-DD]

Reads every file in --input, runs each through Sentinel -> triage ->
Warden, writes one JSON result per input plus summary.json into
--output, persists the calendar when --calendar is given, and prints
a one-line summary plus the daily digest. Exit 0 on success, 2 on
usage error. Stdlib only. Run from the project root.
"""

import argparse
import json
import os
import sys
from datetime import datetime

# Make the project root importable whether this runs as
# `python -m agent.run` or `python3 agent/run.py`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agent.agent import run_directory
from agent.digest import build_digest


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="agent.run",
        description="DeanWay governed inbox agent — triage a directory "
                    "of inputs through Sentinel and the Warden.")
    parser.add_argument("--input", required=True,
                        help="directory of input files (.eml/.txt/.md/"
                             ".html/.csv/.json)")
    parser.add_argument("--output", required=True,
                        help="directory for one JSON result per input "
                             "plus summary.json")
    parser.add_argument("--calendar", default=None,
                        help="JSON file to load/save calendar events")
    parser.add_argument("--date", default=None,
                        help="digest/reference date YYYY-MM-DD "
                             "(default: today)")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.input):
        parser.error("--input %r is not a directory" % args.input)
    date_str = args.date or datetime.now().strftime("%Y-%m-%d")
    try:
        reference = datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError:
        parser.error("--date must be YYYY-MM-DD, got %r" % date_str)

    summary = run_directory(args.input, args.output,
                            calendar_path=args.calendar,
                            reference=reference)

    # The per-input JSON files are the authoritative record; re-read
    # them for the digest (they hold the full Sentinel/triage detail).
    # Skip anything that is not a per-input result dict (e.g. the
    # calendar file, which is a list of events, and summary.json).
    results = []
    for name in sorted(os.listdir(args.output)):
        if name.endswith(".json") and name != "summary.json":
            with open(os.path.join(args.output, name)) as f:
                data = json.load(f)
            if isinstance(data, dict) and "sentinel" in data \
                    and "action" in data:
                results.append(data)

    counts = summary["counts"]
    print("Triaged %(total)d: %(blocked)d blocked, %(escalated)d "
          "escalated, %(scheduled)d scheduled, %(drafts)d drafts, "
          "%(filed)d filed, %(ignored)d ignored, %(needs_jon)d need Jon."
          % counts)
    print(build_digest(results, date_str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
