#!/usr/bin/env python3
"""Pull indicators of compromise out of emails, logs, notes or reports.

  python ioc_extractor.py samples/phishing_email.eml
  python ioc_extractor.py report.txt notes.txt --csv iocs.csv

Finds URLs, domains, email addresses, IPv4 addresses and MD5, SHA-1 and
SHA-256 hashes, including defanged ones such as hxxp://bad[.]example. In a saved
email (.eml) the encoded parts are decoded and attachments are hashed. Output is
defanged unless --live is given, so nobody opens a link by accident.
"""
import argparse
import csv
import hashlib
import ipaddress
import re
import sys
from collections import Counter
from email import message_from_bytes
from email.errors import HeaderParseError
from email.header import decode_header
from urllib.parse import urlsplit

# Names ending in these are treated as files, not domains.
FILE_ENDINGS = set("bat bin cfg conf csv dat dll doc docx evtx exe gif htm html ini jpg jpeg js json lnk log "
                   "msi pdf php png ps1 pst py rar reg sys tmp txt vbs xls xlsx xml zip".split())
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
# Labels inside an Authentication-Results header that look like domains.
HEADER_LABELS = {"header.from", "header.d", "header.i", "header.s", "smtp.mailfrom", "smtp.helo", "smtp.auth"}
LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
DOMAIN = rf"(?:{LABEL}\.)+[a-zA-Z]{{2,24}}"
PATTERNS = {
    "url": re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\]\[{}|\\^`]+", re.I),
    "email": re.compile(rf"(?<![\w.+-])[\w.+-]+@{DOMAIN}(?![\w-])"),
    "ipv4": re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)"),
    "domain": re.compile(rf"(?<![\w.@\\-]){DOMAIN}(?![\w@-]|\.\w)"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
}


def refang(text):
    """Turn common defanged spellings back into normal ones."""
    text = re.sub(r"\bhxxp", "http", text, flags=re.I)
    text = re.sub(r"\[\.\]|\(\.\)|\[dot\]", ".", text, flags=re.I)
    text = re.sub(r"\[@\]|\[at\]", "@", text, flags=re.I)
    return re.sub(r"\[:\]", ":", text).replace("[://]", "://")


def defang(kind, value):
    if kind in ("md5", "sha1", "sha256"):
        return value
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace("@", "[@]").replace(".", "[.]")


def is_ipv4(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def url_host(url):
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def extract(text, include_private=True):
    """Return a Counter keyed by (kind, indicator)."""
    text, found = refang(text), Counter()
    # Reduce each URL to its host before looking for domains and addresses, so
    # that names inside a path or query are not mistaken for domains.
    hosts_only = PATTERNS["url"].sub(lambda match: " " + url_host(match.group()) + " ", text)
    for kind, pattern in PATTERNS.items():
        for match in pattern.findall(hosts_only if kind in ("domain", "ipv4") else text):
            value = match
            if kind == "url":
                value = match.rstrip(".,;:!?)")
                if not url_host(value):
                    continue
            elif kind == "ipv4":
                if not is_ipv4(value):
                    continue
                if not include_private and any(ipaddress.IPv4Address(value) in network for network in PRIVATE):
                    continue
            elif kind == "domain":
                value = value.lower()
                if value in HEADER_LABELS or value.rsplit(".", 1)[1] in FILE_ENDINGS:
                    continue
            else:
                value = value.lower()
            found[kind, value] += 1
    return found


def read_header(value):
    """Return a header as text, decoding encoded words such as =?utf-8?B?...?= where possible."""
    value = re.sub(r"\r?\n(?=[ \t])", "", str(value))
    try:
        parts = decode_header(value)
        return "".join(part if isinstance(part, str) else part.decode(charset or "latin-1", errors="replace") for part, charset in parts)
    except (HeaderParseError, LookupError, ValueError):
        return value


def read_email(raw):
    """Return the searchable text of a saved email, with a SHA-256 line for each attachment."""
    # The older, forgiving parser is used on purpose: evidence is often damaged.
    message = message_from_bytes(raw)
    # These headers look like email addresses or domains but identify the message, not a sender.
    skip = {"message-id", "references", "in-reply-to"}
    pieces = [f"{name}: {read_header(value)}" for name, value in message.raw_items() if name.lower() not in skip]
    for part in message.walk():
        if part.is_multipart():
            continue
        if part.get_filename() or part.get_content_maintype() != "text":
            pieces.append(hashlib.sha256(part.get_payload(decode=True) or b"").hexdigest())
        else:
            data = part.get_payload(decode=True) or b""
            try:
                pieces.append(data.decode(part.get_content_charset() or "utf-8", errors="replace"))
            except LookupError:  # unknown or invented character set
                pieces.append(data.decode("utf-8", errors="replace"))
    return "\n".join(pieces)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="+", help="text files, or - for standard input")
    parser.add_argument("--csv", metavar="FILE", help="also save the results as CSV")
    parser.add_argument("--live", action="store_true", help="do not defang the output")
    parser.add_argument("--no-private", action="store_true", help="leave out internal and loopback IPv4 addresses")
    args = parser.parse_args(argv)

    found = Counter()
    for name in args.files:
        if name == "-":
            text = sys.stdin.read()
        else:
            try:
                with open(name, "rb") as handle:
                    raw = handle.read()
            except OSError as error:
                parser.error(f"{name}: {error.strerror}")
            text = read_email(raw) if name.lower().endswith(".eml") else raw.decode("utf-8", errors="replace")
        found += extract(text, not args.no_private)

    order = list(PATTERNS)
    rows = [(kind, value if args.live else defang(kind, value), count)
            for (kind, value), count in sorted(found.items(), key=lambda item: (order.index(item[0][0]), item[0][1]))]
    for kind, value, count in rows:
        print(f"{kind:8} {count:>4}  {value}")
    print(f"{len(rows)} unique indicators", file=sys.stderr)
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["type", "indicator", "count"])
            writer.writerows(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
