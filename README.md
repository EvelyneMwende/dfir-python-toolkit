# DFIR Python Toolkit

Small, readable Python scripts for common digital forensics and incident response tasks. They need Python 3.9 or later and nothing else, so they are easy to review and to run on an offline analysis machine.

| Script | What it does |
| --- | --- |
| `evidence_hash.py` | Records SHA-256 and MD5 hashes for an evidence folder, then shows what changed, went missing or was added |
| `timestamp_decoder.py` | Lists the plausible meanings of a raw timestamp: Unix, Windows FILETIME, WebKit, Apple Cocoa and .NET |
| `ioc_extractor.py` | Extracts URLs, domains, email addresses, IPv4 addresses and hashes from text, and defangs the output |
| `powershell_decoder.py` | Decodes PowerShell `-EncodedCommand` values found in logs, without running them |
| `logon_triage.py` | Highlights password spraying, failures followed by success, new source addresses and out-of-hours logons |

## Try it

The `samples` folder holds invented data, so every script can be tried straight away.

```
python timestamp_decoder.py 134121284400000000 --offset +03:00
python ioc_extractor.py samples/phishing_email.txt
python powershell_decoder.py samples/process_log.txt
python logon_triage.py samples/logons.csv --offset +03:00
python evidence_hash.py create samples manifest.csv
python evidence_hash.py verify samples manifest.csv
```

Example output from `logon_triage.py`:

```
2026-01-05 14:01:20+03:00  password spray         (several)          198.51.100.24   5 accounts tried within 10 minutes
2026-01-06 02:14:00+03:00  failures then success  finance.officer    203.0.113.77    5 failures in the previous 10 minutes
2026-01-06 02:14:00+03:00  new source             finance.officer    203.0.113.77    previously seen from 10.20.1.14
2026-01-06 02:14:00+03:00  out of hours           finance.officer    203.0.113.77    Tuesday 02:14 local time
```

Add `--help` to any script to see its options.

## Good practice

- Work on a verified copy of the evidence, never the original.
- Treat findings as leads and confirm them against the source artefact.
- A raw timestamp can fit more than one format, so check which one the artefact uses.
- `ioc_extractor.py` treats names ending in common file extensions, such as `.zip`, as files. Review the source text for domains with those endings.

## Tests

```
python -m unittest
```

## See an investigation

[The Midnight Login](https://evelynemwende.github.io) is an interactive, fictional case that puts this kind of evidence in context.

All sample data is invented. Any resemblance to a real organisation or person is coincidental.

## Licence

Released under the [MIT License](LICENSE).
