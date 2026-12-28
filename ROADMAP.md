# Roadmap

One useful script a week, chosen because investigators need it, not to fill a slot. When the queue is empty, releases pause until new ideas are agreed.

## The problems this toolkit works on

| Theme | Why it matters | Source |
| --- | --- | --- |
| Identity and cloud | Identity weaknesses played a material role in almost 90% of investigations | [Unit 42, 2026](https://www.paloaltonetworks.com/resources/research/unit-42-incident-response-report) |
| Email fraud | Business email compromise cost victims about 3 billion US dollars in 2025 | [FBI IC3 report, via CyberScoop](https://cyberscoop.com/fbi-internet-crime-complaint-center-annual-cybercrime-report/) |
| Exploited servers | Exploits were the most common way in, at 32% of intrusions | [Mandiant M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026) |
| Scattered evidence | 87% of attacks crossed two or more attack surfaces, and 48% involved the browser | [Unit 42, 2026](https://www.paloaltonetworks.com/company/press/2026/unit-42-report--ai-and-attack-surface-complexity-fuel-majority-of-breaches) |
| Missing evidence | Logs are absent, too short or cleared by the time the investigation starts | Practitioner experience |

## How a script earns its place

A script is added only if every answer is yes:

1. Does it answer a question that comes up in real investigations?
2. Does it read a format that investigators actually receive, as exported?
3. Does it save real effort, or explain something that larger tools hide?
4. Can it run offline, with Python alone, without changing the evidence?
5. Can it be tested against realistic sample data that includes ordinary activity as well as the attack?

## Queue

Released from the top. The order can change if a new threat makes one more urgent.

| Order | Script | The question it answers | Theme |
| --- | --- | --- | --- |
| 1 | `m365_audit_timeline.py` | What did this account do in Microsoft 365, in order? Reads a Purview audit log export. | Identity and cloud |
| 2 | `mailbox_rule_review.py` | Is someone hiding or forwarding mail? Finds suspicious inbox rules and forwarding. | Email fraud |
| 3 | `email_header_analyser.py` | Where did this message really come from, and did it pass its checks? | Email fraud |
| 4 | `web_log_triage.py` | Was this server attacked, and did it work? Reads IIS, Apache and Nginx logs. | Exploited servers |
| 5 | `log_gap_finder.py` | Which hours of evidence are missing, and does the gap look natural? | Missing evidence |
| 6 | `timeline_merge.py` | What is the single story across sources with different clocks and formats? | Scattered evidence |
| 7 | `oauth_consent_review.py` | Which applications were granted access to mail and files, and by whom? | Identity and cloud |
| 8 | `browser_history_timeline.py` | What was visited and downloaded? Reads Chrome, Edge and Firefox databases. | Scattered evidence |
| 9 | `persistence_review.py` | What was set to start again? Reviews an Autoruns export and scheduled tasks. | Scattered evidence |
| 10 | `remote_tool_finder.py` | Were remote access tools used that nobody approved? | Scattered evidence |
| 11 | `cloudtrail_triage.py` | What did these AWS credentials do? Reads CloudTrail files. | Identity and cloud |
| 12 | `exfil_estimator.py` | How much data left, when and to where, compared with normal? | Scattered evidence |
| 13 | `ransomware_scope.py` | Which folders were encrypted, and when did it start and stop? | Scattered evidence |
| 14 | `custody_log.py` | Who handled this exhibit, and can the record be shown to be unaltered? | Missing evidence |

## Ideas awaiting a decision

These are not released until they are moved into the queue.

- `chat_export_timeline.py`: turn an exported WhatsApp chat into a searchable timeline
- `mobile_money_review.py`: find unusual patterns in a mobile money statement during a fraud enquiry
- `ai_tool_usage_review.py`: show which AI services were used, and how much was sent to them, from proxy logs

## Released

| Date | What | Notes |
| --- | --- | --- |
| 2026-12-28 | First five scripts | Evidence hashing, timestamps, indicators, PowerShell and logon triage |
| 2026-12-28 | Realistic sample data | Scripts now read Entra sign-in exports, saved emails and Windows event exports directly |
