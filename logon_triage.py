#!/usr/bin/env python3
"""Highlight logons worth reviewing first in a CSV export.

  python logon_triage.py samples/entra_signins.csv --offset +03:00

Works on a Microsoft Entra sign-in download, CSV or JSON, or on any CSV with the
columns time, user, source_ip and result (success or failure). Times must be
ISO 8601, and those without an offset are read as UTC. Rows marked Interrupted
are skipped, because the sign-in had not finished.

Four checks are made:
  failures then success   several failed attempts, then one that worked
  password spray          one address failing against many accounts
  new source              a success from an address that user has not used before
  out of hours            a success outside working hours or on a weekend

An account whose failures ended in a success, and that trips another check
from the same address, is listed under "Review first". "New source" is judged only against what came earlier in the same file, so give
it a few days of history. Findings are leads for an investigator, not conclusions.
"""
import argparse
import csv
import io
import json
import sys
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from timestamp_decoder import parse_offset

# Our name for each column, then the names used by known exports.
COLUMNS = {
    "time": ("time", "date (utc)"),
    "user": ("user", "username"),
    "source_ip": ("source_ip", "ip address"),
    "result": ("result", "status"),
}


def read_json(text):
    """Yield the same four columns from an Entra or Microsoft Graph JSON download."""
    records = json.loads(text)
    if isinstance(records, dict):  # Graph wraps the list in "value"
        records = records.get("value", [records])
    for record in records:
        try:
            code = int(record["status"]["errorCode"])
            # 50074 and 50140 are pauses in the sign-in, not failures.
            result = "success" if code == 0 else "interrupted" if code in (50074, 50140) else "failure"
            yield {"time": record["createdDateTime"], "user": record["userPrincipalName"],
                   "source_ip": record["ipAddress"], "result": result}
        except (KeyError, TypeError, ValueError):
            raise ValueError("this JSON does not look like an Entra sign-in download") from None


def load(handle):
    """Return the finished sign-ins from an open CSV or JSON file, oldest first."""
    text = handle.read().lstrip("\ufeff")  # Excel and the portal add a byte-order mark
    if text.lstrip()[:1] in ("[", "{"):
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, ["time", "user", "source_ip", "result"])
        writer.writeheader()
        writer.writerows(read_json(text))
        text = buffer.getvalue()
    reader = csv.DictReader(io.StringIO(text, newline=""))
    present = {name.strip().lower(): name for name in reader.fieldnames or []}
    # Later names win, because an Entra export has both "User" and "Username".
    chosen = {ours: next((present[n] for n in reversed(names) if n in present), None) for ours, names in COLUMNS.items()}
    missing = [ours for ours, name in chosen.items() if name is None]
    if missing:
        raise ValueError(f"missing columns: {', '.join(missing)}")
    events = []
    for number, source in enumerate(reader, 2):
        row = {ours: source[name] or "" for ours, name in chosen.items()}
        try:
            when = datetime.fromisoformat(row["time"].strip().replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            raise ValueError(f"row {number}: unreadable time {row['time']!r}") from None
        result = (row["result"] or "").strip().lower()
        if result == "interrupted":
            continue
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


def review_first(findings):
    """Return {(user, ip): [checks]} for accounts whose failures ended in a success, plus another check.

    A new address after hours is usually someone working from home, so it is not enough alone."""
    seen = defaultdict(list)
    for _, check, user, ip, _ in findings:
        if check not in seen[user, ip]:
            seen[user, ip].append(check)
    return {key: checks for key, checks in seen.items() if len(checks) > 1 and "failures then success" in checks}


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
        print(f"{stamp}  {check:22} {user:24} {ip:15} {detail}")
    for (user, ip), checks in review_first(findings).items():
        print(f"\nReview first: {user} from {ip} ({', '.join(checks)})")
    print(f"{len(findings)} findings from {len(events)} logons", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
