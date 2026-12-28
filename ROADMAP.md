# Roadmap

One useful script a week, chosen because investigators need it, not to fill a slot. When the queue is empty, releases pause until new ideas are agreed.

## The problems this toolkit works on

| Theme | Why it matters | Source |
| --- | --- | --- |
| Identity and cloud | Identity weaknesses played a material role in almost 90% of investigations | [Unit 42, 2026](https://www.paloaltonetworks.com/resources/research/unit-42-incident-response-report) |
| Email fraud | Business email compromise cost victims about 3 billion US dollars in 2025 | [FBI IC3 report, via CyberScoop](https://cyberscoop.com/fbi-internet-crime-complaint-center-annual-cybercrime-report/) |
| Exploited servers | Exploits were the most common way in, at 32% of intrusions | [Mandiant M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) |
| Scattered evidence | 87% of attacks crossed two or more attack surfaces, and 48% involved the browser | [Unit 42, 2026](https://www.paloaltonetworks.com/company/press/2026/unit-42-report--ai-and-attack-surface-complexity-fuel-majority-of-breaches) |
| Fraud enquiries | In Kenya, mobile money records and chat messages are often central to a fraud enquiry | Practitioner experience |
| Missing evidence | Logs are absent, too short or cleared by the time the investigation starts | Practitioner experience |

## How a script earns its place

A script is added only if every answer is yes:

1. Does it answer a question that comes up in real investigations?
2. Does it read a format that investigators actually receive, as exported?
3. Does it save real effort, or explain something that larger tools hide?
4. Can it run offline, with Python alone, without changing the evidence? The one agreed exception is `mobile_money_review.py`, which may use the optional package `pdfplumber` to read PDF statements.
5. Can it be tested against realistic sample data that includes ordinary activity as well as the attack?

## How a script is tested

Nothing is released until all of this passes:

- **Known answers:** results are compared with an independent calculation or a second, simpler implementation.
- **Realistic data:** the attack is found, and innocent lookalikes are not singled out.
- **Damaged data:** empty, truncated, scrambled and random input gives a clear message, never a crash.
- **Real use:** every documented command is run as a user would run it, and the evidence is confirmed unchanged.
- **Several versions:** the tests run on Windows and Linux, with the oldest and newest supported Python.

## Queue

Released from the top. The order can change if a new threat makes one more urgent.

| Order | Script | The question it answers | Theme |
| --- | --- | --- | --- |
| 1 | `mobile_money_review.py` | Is this mobile money statement complete and consistent, and are there unusual patterns such as splitting, rapid pass-through or new recipients? Follow the [layout notes](notes/mobile_money_layout.md). | Fraud enquiries |
| 2 | `m365_audit_timeline.py` | What did this account do in Microsoft 365, in order? Reads a Purview audit log export. | Identity and cloud |
| 3 | `mailbox_rule_review.py` | Is someone hiding or forwarding mail? Finds suspicious inbox rules and forwarding. | Email fraud |
| 4 | `chat_export_timeline.py` | What was said, by whom and when? Turns an exported WhatsApp chat into a searchable timeline. | Fraud enquiries |
| 5 | `email_header_analyser.py` | Where did this message really come from, and did it pass its checks? | Email fraud |
| 6 | `web_log_triage.py` | Was this server attacked, and did it work? Reads IIS, Apache and Nginx logs. | Exploited servers |
| 7 | `log_gap_finder.py` | Which hours of evidence are missing, and does the gap look natural? | Missing evidence |
| 8 | `ai_tool_usage_review.py` | Which AI services were used, by whom, and how much was sent to them? Reads proxy logs. | Missing evidence |
| 9 | `timeline_merge.py` | What is the single story across sources with different clocks and formats? | Scattered evidence |
| 10 | `oauth_consent_review.py` | Which applications were granted access to mail and files, and by whom? | Identity and cloud |
| 11 | `browser_history_timeline.py` | What was visited and downloaded? Reads Chrome, Edge and Firefox databases. | Scattered evidence |
| 12 | `persistence_review.py` | What was set to start again? Reviews an Autoruns export and scheduled tasks. | Scattered evidence |
| 13 | `remote_tool_finder.py` | Were remote access tools used that nobody approved? | Scattered evidence |
| 14 | `cloudtrail_triage.py` | What did these AWS credentials do? Reads CloudTrail files. | Identity and cloud |
| 15 | `exfil_estimator.py` | How much data left, when and to where, compared with normal? | Scattered evidence |
| 16 | `ransomware_scope.py` | Which folders were encrypted, and when did it start and stop? | Scattered evidence |
| 17 | `custody_log.py` | Who handled this exhibit, and can the record be shown to be unaltered? | Missing evidence |

## Ideas awaiting a decision

None at present. New ideas are listed here first and are not released until they are moved into the queue.

## Released

| Date | What | Notes |
| --- | --- | --- |
| 2026-12-28 | First five scripts | Evidence hashing, timestamps, indicators, PowerShell and logon triage |
| 2026-12-28 | Realistic sample data | Scripts now read Entra sign-in exports, saved emails and Windows event exports directly |
| 2026-12-28 | Full export layouts and a tougher test suite | Sign-in triage also reads JSON downloads, and the timestamp decoder reads hex in either byte order |
