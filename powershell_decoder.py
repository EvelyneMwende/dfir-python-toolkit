#!/usr/bin/env python3
"""Decode PowerShell -EncodedCommand values found in logs, without running them.

  python powershell_decoder.py samples/security_4688.txt

Reads any text log, such as the output of: wevtutil qe Security /f:text

Each decoded command is printed with any traits worth a closer look. Commands
encoded inside other commands are unwrapped too. A trait is a lead, not proof:
administrators use many of the same features.
"""
import argparse
import base64
import binascii
import re
import sys

# PowerShell accepts shortened forms such as -e, -ec, -enc and -EncodedCommand.
ENCODED = re.compile(r"(?<!\S)[-/](?:ec|e(?:n(?:c[a-z]*)?)?)[\s:]+[\"']?([A-Za-z0-9+/]{12,}={0,2})", re.I)
TRAITS = {
    "downloads content": r"DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|\biwr\b|Net\.WebClient|Start-BitsTransfer",
    "runs text as code": r"Invoke-Expression|\biex\b",
    "decodes Base64": r"FromBase64String",
    "hides its window": r"-w(?:indowstyle)?\s+hidden",
    "bypasses execution policy": r"-(?:ep|ex(?:ec(?:utionpolicy)?)?)\s+bypass",
    "touches Defender settings": r"(?:Set|Add)-MpPreference",
    "clears event logs": r"Clear-EventLog|wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b",
}


def decode_value(value):
    """Return the UTF-16LE text inside a Base64 value, or None if it is not readable text."""
    try:
        text = base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError):
        return None
    readable = sum(c.isprintable() or c in "\r\n\t" for c in text)
    return text if text and readable / len(text) > 0.9 else None


def decode_line(line, depth=5):
    """Return every command decoded from a line, outermost first."""
    results = []
    for value in ENCODED.findall(line):
        text = decode_value(value)
        if text is not None:
            results.append(text)
            if depth > 1:
                results.extend(decode_line(text, depth - 1))
    return results


def traits(text):
    return [name for name, pattern in TRAITS.items() if re.search(pattern, text, re.I)]


def safe(text):
    """Escape control characters so decoded text cannot alter the terminal."""
    return "".join(c if c.isprintable() or c == "\n" else "" if c == "\r" else repr(c)[1:-1] for c in text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("file", help="text log to search, or - for standard input")
    args = parser.parse_args(argv)
    if args.file == "-":
        lines = sys.stdin.readlines()
    else:
        try:
            with open(args.file, "rb") as handle:
                raw = handle.read()
        except OSError as error:
            parser.error(f"{args.file}: {error.strerror}")
        # Windows tools often export logs as UTF-16.
        encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        lines = raw.decode(encoding, errors="replace").splitlines()

    count = 0
    for number, line in enumerate(lines, 1):
        for text in decode_line(line):
            count += 1
            print(f"Line {number}")
            print("  " + safe(text).replace("\n", "\n  "))
            found = sorted(set(traits(line) + traits(text)))
            print(f"  Traits: {', '.join(found) or 'none noted'}\n")
    print(f"{count} encoded commands decoded", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
