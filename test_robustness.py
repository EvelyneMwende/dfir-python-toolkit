"""Harder checks: independent answers, damaged input, random data and real use from the command line.

Run with: python -m unittest
"""
import base64
import csv
import hashlib
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import ioc_extractor
import logon_triage
import powershell_decoder
import timestamp_decoder

HERE = Path(__file__).parent
SAMPLES = HERE / "samples"
UTC = timezone.utc


def run(*args, **options):
    """Run a script as a user would and return (exit code, output, errors)."""
    done = subprocess.run([sys.executable, *map(str, args)], cwd=HERE, capture_output=True, timeout=60,
                          env={**os.environ, "PYTHONIOENCODING": "utf-8"}, **options)
    return done.returncode, done.stdout.decode("utf-8", "replace"), done.stderr.decode("utf-8", "replace")


class CommandLine(unittest.TestCase):
    """Every example in the documentation works, and mistakes give a message instead of a crash."""

    def test_documented_examples(self):
        for command, expected in [
            (["logon_triage.py", "samples/entra_signins.csv", "--offset", "+03:00"], "Review first: j.wambua@corp.example from 203.0.113.77"),
            (["logon_triage.py", "samples/entra_signins.json", "--offset", "+03:00"], "Review first: j.wambua@corp.example from 203.0.113.77"),
            (["ioc_extractor.py", "samples/phishing_email.eml"], "hxxps://supplier-invoices[.]example/corp/login"),
            (["powershell_decoder.py", "samples/security_4688.txt"], "Copy-Item"),
            (["timestamp_decoder.py", "--file", "samples/artefact_timestamps.txt"], "2026-01-05 23:38:10.447182"),
        ]:
            code, output, errors = run(*command)
            self.assertEqual(code, 0, errors)
            self.assertIn(expected, output)

    def test_mistakes_are_explained(self):
        with tempfile.TemporaryDirectory() as temp:
            empty = Path(temp, "empty.csv")
            empty.write_bytes(b"")
            wrong = Path(temp, "wrong.json")
            wrong.write_text('{"value": [{"a": 1}]}')
            broken = Path(temp, "broken.json")
            broken.write_text('[{"a": ')
            for command in (["logon_triage.py", empty], ["logon_triage.py", wrong], ["logon_triage.py", broken],
                            ["logon_triage.py", "nothing.csv"], ["ioc_extractor.py", "nothing.txt"],
                            ["powershell_decoder.py", "nothing.txt"], ["timestamp_decoder.py", "yesterday"],
                            ["timestamp_decoder.py"], ["evidence_hash.py", "verify", temp, "nothing.csv"]):
                code, _, errors = run(*command)
                self.assertEqual(code, 2, command)
                self.assertIn("error:", errors)
                self.assertNotIn("Traceback", errors)

    def test_evidence_is_never_changed(self):
        before = {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in SAMPLES.iterdir() if p.is_file()}
        self.test_documented_examples()
        after = {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in SAMPLES.iterdir() if p.is_file()}
        self.assertEqual(before, after)

    def test_samples_rebuild_identically(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, "make_samples.py").write_bytes((SAMPLES / "make_samples.py").read_bytes())
            subprocess.run([sys.executable, str(Path(temp, "make_samples.py"))], check=True, capture_output=True)
            for name in ("entra_signins.csv", "entra_signins.json", "phishing_email.eml", "security_4688.txt", "artefact_timestamps.txt",
                         "mobile_money_statement.csv", "mobile_money_statement.pdf"):
                self.assertEqual(Path(temp, name).read_bytes().replace(b"\r\n", b"\n"),
                                 (SAMPLES / name).read_bytes().replace(b"\r\n", b"\n"), name)


class MobileMoneySample(unittest.TestCase):
    """The fictional statement must be right before any script is judged by it."""

    def setUp(self):
        with open(SAMPLES / "mobile_money_statement.csv", newline="", encoding="utf-8") as handle:
            self.rows = list(csv.DictReader(handle))[::-1]  # oldest first
        for row in self.rows:
            for name in ("Paid In", "Withdrawn", "Balance"):
                row[name] = Decimal(row[name].replace(",", "") or 0)

    def test_only_the_planned_gap(self):
        gaps = [(before["Completion Time"][:10], after["Completion Time"][:10], after["Balance"] - before["Balance"] - after["Paid In"] - after["Withdrawn"])
                for before, after in zip(self.rows, self.rows[1:])]
        self.assertEqual([gap for gap in gaps if gap[2]], [("2025-12-15", "2025-12-16", Decimal("-7490.00"))])

    def test_receipts_match_dates_and_details_are_unusable(self):
        for row in self.rows:
            when = datetime.fromisoformat(row["Completion Time"])
            self.assertEqual("0123456789ABCDEFGHIJKLMNOPQRSTUV".index(row["Receipt No."][2]), when.day)
            self.assertEqual(row["Receipt No."][8:], "00")
            self.assertNotRegex(row["Details"], r"(?<!\d)(?:254|0)7\d{8}")  # never a complete phone number
        # The running part climbs, and starts again about every ten days.
        counters = [row["Receipt No."][4:8] for row in self.rows]
        restarts = sum(later < earlier for earlier, later in zip(counters, counters[1:]))
        self.assertIn(restarts, range(8, 10))

    def test_pdf_holds_every_entry_and_says_it_is_fictional(self):
        pdf = (SAMPLES / "mobile_money_statement.pdf").read_bytes()
        pages = pdf.count(b"/Type/Page/")
        self.assertEqual(pdf.count(b"(FICTIONAL SAMPLE DATA)"), pages)
        self.assertEqual(pdf.count(b"Not issued by"), pages)
        for row in self.rows:
            self.assertIn(b"(" + row["Receipt No."].encode() + b")", pdf)
            self.assertIn(f"({row['Balance']:,.2f})".encode(), pdf)


class EvidenceHash(unittest.TestCase):
    def test_awkward_files(self):
        with tempfile.TemporaryDirectory() as temp:
            folder, manifest = Path(temp, "case"), Path(temp, "m.csv")
            folder.mkdir()
            contents = {"empty": b"", "comma, and space.txt": b"a", "Ushahidi_ñandú_証拠.txt": b"unicode name",
                        "exactly_one_block.bin": b"\0" * 1048576, "just_over.bin": os.urandom(1048577)}
            for name, data in contents.items():
                (folder / name).write_bytes(data)
            self.assertEqual(run("evidence_hash.py", "create", folder, manifest)[0], 0)
            with open(manifest, newline="", encoding="utf-8") as handle:
                rows = {row["path"]: row for row in csv.DictReader(handle)}
            for name, data in contents.items():
                self.assertEqual(rows[name]["sha256"], hashlib.sha256(data).hexdigest())
                self.assertEqual(rows[name]["md5"], hashlib.md5(data).hexdigest())
            self.assertEqual(run("evidence_hash.py", "verify", folder, manifest)[0], 0)
            # One changed bit, with the size and the modified time put back as they were.
            target = folder / "exactly_one_block.bin"
            info = target.stat()
            target.write_bytes(b"\1" + b"\0" * 1048575)
            os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
            code, output, _ = run("evidence_hash.py", "verify", folder, manifest)
            self.assertEqual(code, 1)
            self.assertIn("CHANGED  exactly_one_block.bin", output)
            self.assertEqual(run("evidence_hash.py", "create", folder, manifest)[0], 2)  # never overwrites


class Timestamps(unittest.TestCase):
    def test_random_moments_against_separate_arithmetic(self):
        rng = random.Random(1)
        for _ in range(2000):
            when = datetime(2001, 1, 3, tzinfo=UTC) + timedelta(seconds=rng.randint(0, 10**9))
            unix = int(when.timestamp())
            for name, value in (("Unix seconds", unix), ("Unix milliseconds", unix * 1000), ("Windows FILETIME", (unix + 11644473600) * 10**7),
                                ("WebKit / Chrome", (unix + 11644473600) * 10**6), ("Apple Cocoa seconds", unix - 978307200),
                                (".NET ticks", (unix + 62135596800) * 10**7)):
                self.assertIn((name, when), timestamp_decoder.decode(Decimal(value)))

    def test_reversed_hex(self):
        _, output, _ = run("timestamp_decoder.py", "0x2019d356547edc01")
        self.assertIn("Windows FILETIME, reversed", output)
        self.assertIn("2026-01-05 15:02:41.330000", output)

    def test_extreme_values(self):
        for value in ("0", "-1", "1e400", "9" * 60, "NaN", "Infinity", "0xffffffffffffffff"):
            code, _, errors = run("timestamp_decoder.py", "--", value)
            self.assertIn(code, (1, 2), value)
            self.assertNotIn("Traceback", errors)


class PowerShell(unittest.TestCase):
    def test_random_commands_survive_a_round_trip(self):
        rng = random.Random(2)
        letters = "abcXYZ019 $_|;()'\"\\/-.é証"
        for _ in range(500):
            text = "Get-Item " + "".join(rng.choice(letters) for _ in range(rng.randint(3, 80)))
            value = base64.b64encode(text.encode("utf-16-le")).decode()
            flag = rng.choice(["-e", "-ec", "-En", "-enc", "-EncodedCommand", "/enc"])
            self.assertEqual(powershell_decoder.decode_line(f"powershell.exe {flag} {value}")[0], text)

    def test_random_bytes_do_not_crash_it(self):
        rng = random.Random(3)
        for _ in range(500):
            value = base64.b64encode(rng.randbytes(rng.randint(10, 60))).decode()
            for text in powershell_decoder.decode_line(f"-enc {value}"):
                powershell_decoder.safe(text)

    def test_utf16_log_and_terminal_control_codes(self):
        with tempfile.TemporaryDirectory() as temp:
            value = base64.b64encode("echo \x1b[2Jhidden".encode("utf-16-le")).decode()
            log = Path(temp, "log.txt")
            log.write_text(f"powershell -enc {value}\n", encoding="utf-16")
            code, output, _ = run("powershell_decoder.py", log)
            self.assertEqual(code, 0)
            self.assertIn("hidden", output)
            self.assertNotIn("\x1b", output)


class Indicators(unittest.TestCase):
    def test_defanged_and_live_agree(self):
        live = "https://a.bad.example/x and 203.0.113.9 and user@bad.example"
        dead = "hxxps[:]//a[.]bad[.]example/x and 203[.]0[.]113[.]9 and user[@]bad[.]example"
        self.assertEqual(ioc_extractor.extract(live), ioc_extractor.extract(dead))

    def test_things_that_are_not_indicators(self):
        for text in ("256.1.1.1", "version 10.0.19045.3803.1", "report.docx", "a" * 33, "g" * 64, "http://", "https://[bad", ""):
            self.assertEqual(dict(ioc_extractor.extract(text)), {}, text)

    def test_encoded_headers(self):
        subject = base64.b64encode("See https://hidden.example/a".encode()).decode()
        raw = f"Subject: =?utf-8?B?{subject}?=\r\nFrom: a@b.example\r\n\r\nbody".encode()
        self.assertIn(("url", "https://hidden.example/a"), ioc_extractor.extract(ioc_extractor.read_email(raw)))
        broken = b"Subject: =?utf-8?B?!!!?= =?no-such-set?Q?x?=\r\n\r\nhttps://body.example/b"
        self.assertIn(("url", "https://body.example/b"), ioc_extractor.extract(ioc_extractor.read_email(broken)))

    def test_random_bytes_and_broken_emails(self):
        rng = random.Random(4)
        good = (SAMPLES / "phishing_email.eml").read_bytes()
        for _ in range(150):
            damaged = bytearray(good)
            for _ in range(rng.randint(1, 60)):
                damaged[rng.randrange(len(damaged))] = rng.randrange(256)
            ioc_extractor.extract(ioc_extractor.read_email(bytes(damaged[:rng.randint(1, len(damaged))])))

    def test_large_file_is_quick(self):
        text = ("Jan  6 02:14:06 fw01 action=allow src=203.0.113.77 dst=10.20.1.14 host=files.cloud-drop.example "
                "url=https://files.cloud-drop.example/upload user=j.wambua@corp.example\n") * 20000
        start = time.perf_counter()
        ioc_extractor.extract(text)
        self.assertLess(time.perf_counter() - start, 20)


class Logons(unittest.TestCase):
    def test_against_a_simple_second_implementation(self):
        """Compare two checks with slow, obvious versions on random sign-ins."""
        rng = random.Random(5)
        for _ in range(60):
            base = datetime(2026, 1, 5, 8, tzinfo=UTC)
            # Unique times, so that the order of events is never in doubt.
            moments = sorted(rng.sample(range(7200), 120))
            events = [{"time": base + timedelta(seconds=m), "user": rng.choice("abc"), "ip": rng.choice(("10.0.0.1", "10.0.0.2")),
                       "ok": rng.random() < 0.25} for m in moments]
            found = {(f[0], f[1]) for f in logon_triage.triage(events, start=0, end=24)}
            expected = set()
            for n, event in enumerate(events):
                if not event["ok"]:
                    continue
                earlier = [e for e in events[:n] if e["user"] == event["user"]]
                since = []
                for e in reversed(earlier):
                    if e["ok"] or event["time"] - e["time"] > timedelta(minutes=10):
                        break
                    since.append(e)
                if len(since) >= 5:
                    expected.add((event["time"], "failures then success"))
                used = {e["ip"] for e in earlier if e["ok"]}
                if used and event["ip"] not in used:
                    expected.add((event["time"], "new source"))
            self.assertEqual({f for f in found if f[1] != "password spray"}, expected)

    def test_innocent_lookalikes_are_not_reviewed_first(self):
        with open(SAMPLES / "entra_signins.csv", newline="", encoding="utf-8-sig") as handle:
            findings = logon_triage.triage(logon_triage.load(handle), timestamp_decoder.parse_offset("+03:00"))
        checks = {(user.split("@")[0], check) for _, check, user, _, _ in findings}
        self.assertIn(("k.ndungu", "failures then success"), checks)  # a phone with an old password
        self.assertIn(("l.omondi", "new source"), checks)  # a business trip
        self.assertEqual(len(logon_triage.review_first(findings)), 1)

    def test_graph_wrapper_and_line_endings(self):
        records = json.loads((SAMPLES / "entra_signins.json").read_text(encoding="utf-8"))
        plain = logon_triage.load(io.StringIO(json.dumps(records)))
        self.assertEqual(plain, logon_triage.load(io.StringIO(json.dumps({"value": records}))))
        rows = "time,user,source_ip,result\r\n2026-01-05T08:00:00Z,a,10.0.0.1,success\r\n"
        self.assertEqual(len(logon_triage.load(io.StringIO("\ufeff" + rows, newline=""))), 1)


if __name__ == "__main__":
    unittest.main()
