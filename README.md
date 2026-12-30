![DFIR Python Toolkit](assets/banner.png)

# DFIR Python Toolkit

[![tests](https://github.com/EvelyneMwende/dfir-python-toolkit/actions/workflows/tests.yml/badge.svg)](https://github.com/EvelyneMwende/dfir-python-toolkit/actions/workflows/tests.yml)

Small, readable Python scripts for common digital forensics and incident response tasks. They need Python 3.9 or later and nothing else, so they are easy to review and to run on an offline analysis machine.

| Script | What it does |
| --- | --- |
| <img src="assets/evidence_hash.svg" width="40" height="40" alt=""><br>[`evidence_hash.py`](evidence_hash.py) | Records SHA-256 and MD5 hashes for an evidence folder, then shows what changed, went missing or was added |
| <img src="assets/timestamp_decoder.svg" width="40" height="40" alt=""><br>[`timestamp_decoder.py`](timestamp_decoder.py) | Lists the plausible meanings of a raw timestamp: Unix, Windows FILETIME, WebKit, Apple Cocoa and .NET |
| <img src="assets/ioc_extractor.svg" width="40" height="40" alt=""><br>[`ioc_extractor.py`](ioc_extractor.py) | Extracts URLs, domains, email addresses, IPv4 addresses and hashes from text or a saved email, and defangs the output |
| <img src="assets/powershell_decoder.svg" width="40" height="40" alt=""><br>[`powershell_decoder.py`](powershell_decoder.py) | Decodes PowerShell `-EncodedCommand` values found in logs, without running them |
| <img src="assets/logon_triage.svg" width="40" height="40" alt=""><br>[`logon_triage.py`](logon_triage.py) | Highlights password spraying, failures followed by success, new source addresses and out-of-hours logons in a Microsoft Entra download (CSV or JSON) or a simple CSV |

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

Most samples follow one invented incident, the same one as [The Midnight Login](https://evelynemwende.github.io/midnight-login/), in the layouts that investigators receive. The attack sits among ordinary activity, so the scripts have to earn their findings.

| File | Modelled on | What is in it |
| --- | --- | --- |
| `entra_signins.csv` | A Microsoft Entra sign-in download, with all 53 columns | Two weeks for 40 staff and a service account: a password spray and a stolen account, among a business trip, staff working from home and a phone retrying an old password |
| `entra_signins.json` | The JSON version of the same download | The day and night of the attack |
| `phishing_email.eml` | A message saved from a mail client | Full routing and authentication headers, encoded text and HTML parts, and an attachment |
| `security_4688.txt` | Output of `wevtutil qe Security /f:text` | 238 process creation events, including a monitoring agent that uses encoded commands legitimately |
| `artefact_timestamps.txt` | Values copied from different artefacts | Seven moments from one incident, in the formats that each artefact uses |
| `mobile_money_statement.pdf` and `.csv` | A Kenyan mobile money statement | Three months from an invented provider: salary, rent and a savings group, with a missing payment, a split withdrawal and money that leaves minutes after it arrives |

`samples/make_samples.py` rebuilds all of them. In the sign-in log, `logon_triage.py` picks one account out of 882 finished sign-ins:

![Output of logon_triage.py, with one account highlighted for review first](assets/logon_triage_output.png)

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

The 38 tests compare results with independent calculations, run every command shown here, and feed the scripts damaged and random data. They run on Windows and Linux after every change.

## Disclaimer

All sample data is invented. Any resemblance to a real organisation or person is coincidental.

## Licence

Released under the [MIT License](LICENSE).
