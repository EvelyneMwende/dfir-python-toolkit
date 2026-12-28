# DFIR Python Toolkit

Small, readable Python scripts for common digital forensics and incident response tasks. They need Python 3.9 or later and nothing else, so they are easy to review and to run on an offline analysis machine.

| Script | What it does |
| --- | --- |
| `evidence_hash.py` | Records SHA-256 and MD5 hashes for an evidence folder, then shows what changed, went missing or was added |
| `timestamp_decoder.py` | Lists the plausible meanings of a raw timestamp: Unix, Windows FILETIME, WebKit, Apple Cocoa and .NET |
| `ioc_extractor.py` | Extracts URLs, domains, email addresses, IPv4 addresses and hashes from text or a saved email, and defangs the output |
| `powershell_decoder.py` | Decodes PowerShell `-EncodedCommand` values found in logs, without running them |
| `logon_triage.py` | Highlights password spraying, failures followed by success, new source addresses and out-of-hours logons in a Microsoft Entra export or a simple CSV |

New scripts are added as they are ready. See the [roadmap](ROADMAP.md) for what comes next and why.

## Try it

```
python logon_triage.py samples/entra_signins.csv --offset +03:00
python ioc_extractor.py samples/phishing_email.eml
python powershell_decoder.py samples/security_4688.txt
python timestamp_decoder.py --file samples/artefact_timestamps.txt
python evidence_hash.py create samples manifest.csv
python evidence_hash.py verify samples manifest.csv
```

## The sample data

The samples follow one invented incident, the same one as [The Midnight Login](https://evelynemwende.github.io), in the layouts that investigators receive. The attack sits among ordinary activity, so the scripts have to earn their findings.

| File | Modelled on | What is in it |
| --- | --- | --- |
| `entra_signins.csv` | A Microsoft Entra sign-in export | A working week for 20 staff and a service account, with a password spray, a stolen account, a business trip and staff working from home |
| `phishing_email.eml` | A message saved from a mail client | Full routing headers, encoded text and HTML parts, and an attachment |
| `security_4688.txt` | Output of `wevtutil qe Security /f:text` | Process creation events, including a monitoring agent that uses encoded commands legitimately |
| `artefact_timestamps.txt` | Values copied from different artefacts | One night recorded in six time formats |

`samples/make_samples.py` rebuilds all four. From the sign-in log, `logon_triage.py` reaches this:

```
Review first: j.wambua@corp.example from 203.0.113.77 (failures then success, new source, out of hours)
22 findings from 294 logons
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

## Disclaimer

All sample data is invented. Any resemblance to a real organisation or person is coincidental.

## Licence

Released under the [MIT License](LICENSE).
