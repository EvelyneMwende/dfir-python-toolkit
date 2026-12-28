#!/usr/bin/env python3
"""Highlight logons worth reviewing first in a CSV export.

  python logon_triage.py samples/logons.csv --offset +03:00

The CSV needs the columns time, user, source_ip and result, where result is
success or failure and time is ISO 8601. Times without an offset are read as UTC.

Four checks are made:
  failures then success   several failed attempts, then one that worked
  password spray          one address failing against many accounts
  new source              a success from an address that user has not used before
  out of hours            a success outside working hours or on a weekend

Findings are leads for an investigator, not conclusions.
"""
import argparse
import csv
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from timestamp_decoder import parse_offset

COLUMNS = {"time", "user", "source_ip", "result"}


def load(handle):
    reader = csv.DictReader(handle)
    missing = COLUMNS - set(reader.fieldnames or [])
    if missing:
        raise ValueError(f"missing columns: {', '.join(sorted(missing))}")
    events = []
    for number, row in enumerate(reader, 2):
        try:
            when = datetime.fromisoformat(row["time"].strip().replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            raise ValueError(f"row {number}: unreadable time {row['time']!r}") from None
        result = (row["result"] or "").strip().lower()
        if result not in ("success", "failure"):
            raise ValueError(f"row {number}: result must be success or failure")
        when = when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)
        events.append({"time": when, "user": (row["user"] or "").strip().lower(),
                       "ip": (row["source_ip"] or "").strip(), "ok": result == "success"})
    return sorted(events, key=lambda event: event["time"])


def triage(events, zone=timezone.utc, start=7, end=19, failures=5, spray=5, minutes=10):
    """Return [(time, check, user, ip, detail)] in time order."""
    window, findings = timedelta(minutes=minutes), []
    user_failures, ip_failures = defaultdict(deque), defaultdict(deque)
    sources, sprayed = defaultdict(set), {}
    for event in events:
        now, user, ip = event["time"], event["user"], event["ip"]

        def add(check, detail, who=user):
            findings.append((now, check, who, ip, detail))

        recent = user_failures[user]
        while recent and now - recent[0] > window:
            recent.popleft()
        if not event["ok"]:
            recent.append(now)
            attempts = ip_failures[ip]
            attempts.append((now, user))
            while now - attempts[0][0] > window:
                attempts.popleft()
            targets = {name for _, name in attempts}
            # Report each burst once rather than on every further failure.
            if len(targets) >= spray and (ip not in sprayed or now - sprayed[ip] > window):
                add("password spray", f"{len(targets)} accounts tried within {minutes} minutes", "(several)")
            if len(targets) >= spray:
                sprayed[ip] = now
            continue

        if len(recent) >= failures:
            add("failures then success", f"{len(recent)} failures in the previous {minutes} minutes")
        recent.clear()
        if sources[user] and ip not in sources[user]:
            add("new source", f"previously seen from {', '.join(sorted(sources[user]))}")
        sources[user].add(ip)
        local = now.astimezone(zone)
        if local.weekday() >= 5 or not start <= local.hour < end:
            add("out of hours", local.strftime("%A %H:%M local time"))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file")
    parser.add_argument("--offset", type=parse_offset, default=timezone.utc, help="local UTC offset, for example +03:00")
    parser.add_argument("--start", type=int, default=7, help="hour work starts (default 7)")
    parser.add_argument("--end", type=int, default=19, help="hour work ends (default 19)")
    parser.add_argument("--failures", type=int, default=5, help="failures before a success (default 5)")
    parser.add_argument("--spray", type=int, default=5, help="accounts tried from one address (default 5)")
    parser.add_argument("--minutes", type=int, default=10, help="time window (default 10)")
    args = parser.parse_args(argv)
    try:
        with open(args.file, newline="", encoding="utf-8-sig") as handle:
            events = load(handle)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    findings = triage(events, args.offset, args.start, args.end, args.failures, args.spray, args.minutes)
    for when, check, user, ip, detail in findings:
        stamp = when.astimezone(args.offset).isoformat(sep=" ", timespec="seconds")
        print(f"{stamp}  {check:22} {user:18} {ip:15} {detail}")
    print(f"{len(findings)} findings from {len(events)} logons", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
