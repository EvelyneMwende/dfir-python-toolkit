#!/usr/bin/env python3
"""Work out what a raw timestamp from an artefact could mean.

  python timestamp_decoder.py 134121284400000000
  python timestamp_decoder.py 1767571200 --offset +03:00
  python timestamp_decoder.py 0x2019d356547edc01
  python timestamp_decoder.py --file samples/artefact_timestamps.txt

Every format that gives a plausible date is listed, because a bare number can
fit more than one. Confirm the format against the artefact it came from.
"""
import argparse
import re
import sys
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation

UTC = timezone.utc
# name: (epoch, units per second)
FORMATS = {
    "Unix seconds": (datetime(1970, 1, 1, tzinfo=UTC), 1),
    "Unix milliseconds": (datetime(1970, 1, 1, tzinfo=UTC), 10**3),
    "Unix microseconds": (datetime(1970, 1, 1, tzinfo=UTC), 10**6),
    "Unix nanoseconds": (datetime(1970, 1, 1, tzinfo=UTC), 10**9),
    "Windows FILETIME": (datetime(1601, 1, 1, tzinfo=UTC), 10**7),
    "WebKit / Chrome": (datetime(1601, 1, 1, tzinfo=UTC), 10**6),
    "Apple Cocoa seconds": (datetime(2001, 1, 1, tzinfo=UTC), 1),
    "Apple Cocoa nanoseconds": (datetime(2001, 1, 1, tzinfo=UTC), 10**9),
    ".NET ticks": (datetime(1, 1, 1, tzinfo=UTC), 10**7),
}


def parse_offset(text):
    match = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", text)
    if not match or int(match[2]) > 14 or int(match[3]) > 59:
        raise argparse.ArgumentTypeError("use a UTC offset such as +03:00")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return timezone(-delta if match[1] == "-" else delta)


def decode(value, first_year=1995, last_year=2040):
    """Return [(format name, UTC datetime)] for each plausible reading of value."""
    results = []
    for name, (epoch, units) in FORMATS.items():
        try:
            when = epoch + timedelta(microseconds=int(value * 10**6 / units))
        except OverflowError:
            continue
        # A small number read in a very fine unit lands on the epoch itself, which means nothing.
        if first_year <= when.year <= last_year and when - epoch > timedelta(days=1):
            results.append((name, when))
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("values", nargs="*", help="decimal numbers, or hexadecimal starting with 0x")
    parser.add_argument("--file", help="text file with a number at the start of each line, then any note")
    parser.add_argument("--offset", type=parse_offset, help="also show local time, for example +03:00")
    args = parser.parse_args(argv)
    items = [(text, "") for text in args.values]
    if args.file:
        try:
            with open(args.file, encoding="utf-8-sig") as handle:
                for line in handle:
                    text, _, note = line.strip().partition(" ")
                    if text and not text.startswith("#"):
                        items.append((text, note.strip()))
        except OSError as error:
            parser.error(f"{args.file}: {error.strerror}")
    if not items:
        parser.error("give at least one number, or --file")
    status = 0
    for text, note in items:
        try:
            value = Decimal(int(text, 16)) if text.lower().startswith("0x") else Decimal(text)
            if not value.is_finite():
                raise ValueError
        except (InvalidOperation, ValueError):
            parser.error(f"not a number: {text}")
        print(f"{text}  {note}".rstrip())
        matches = decode(value)
        digits = text[2:]
        if text.lower().startswith("0x") and len(digits) in (8, 16):
            # Hex viewers show Windows values lowest byte first, so try that order too.
            swapped = Decimal(int.from_bytes(bytes.fromhex(digits), "little"))
            matches += [(f"{name}, reversed", when) for name, when in decode(swapped)]
        for name, when in matches:
            local = f"   {when.astimezone(args.offset).isoformat(sep=' ')}" if args.offset else ""
            print(f"  {name:34} {when.isoformat(sep=' ')}{local}")
        if not matches:
            print("  No plausible date between 1995 and 2040")
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
