"""Run with: python -m unittest"""
import base64
import contextlib
import io
import tempfile
import unittest
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

import evidence_hash
import ioc_extractor
import logon_triage
import powershell_decoder
import timestamp_decoder

SAMPLES = Path(__file__).parent / "samples"


def quiet(function, *args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return function(*args)


def encode(text):
    return base64.b64encode(text.encode("utf-16-le")).decode()


class EvidenceHash(unittest.TestCase):
    def test_known_hash_and_change_detection(self):
        with tempfile.TemporaryDirectory() as temp:
            folder, manifest = Path(temp, "evidence"), Path(temp, "manifest.csv")
            (folder / "sub").mkdir(parents=True)
            (folder / "a.txt").write_bytes(b"abc")
            (folder / "sub" / "b.txt").write_bytes(b"")
            sha256, md5 = evidence_hash.hash_file(folder / "a.txt")
            self.assertEqual(sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            self.assertEqual(md5, "900150983cd24fb0d6963f7d28e17f72")
            self.assertEqual(quiet(evidence_hash.main, ["create", str(folder), str(manifest)]), 0)
            old, _ = evidence_hash.scan(folder)
            self.assertEqual(quiet(evidence_hash.main, ["verify", str(folder), str(manifest)]), 0)
            (folder / "a.txt").write_bytes(b"abd")
            (folder / "sub" / "b.txt").unlink()
            (folder / "c.txt").write_bytes(b"new")
            new, _ = evidence_hash.scan(folder)
            self.assertEqual(evidence_hash.compare(old, new), (["a.txt"], ["sub/b.txt"], ["c.txt"]))
            self.assertEqual(quiet(evidence_hash.main, ["verify", str(folder), str(manifest)]), 1)

    def test_refuses_to_write_into_evidence(self):
        with tempfile.TemporaryDirectory() as temp, self.assertRaises(SystemExit):
            quiet(evidence_hash.main, ["create", temp, str(Path(temp, "manifest.csv"))])


class Timestamps(unittest.TestCase):
    def test_sample_file_and_epoch_noise(self):
        self.assertEqual(quiet(timestamp_decoder.main, ["--file", str(SAMPLES / "artefact_timestamps.txt")]), 0)
        self.assertEqual([name for name, _ in timestamp_decoder.decode(Decimal(1767657927))], ["Unix seconds"])

    def test_each_format(self):
        when = datetime(2026, 1, 5, tzinfo=timezone.utc)
        for name, (epoch, units) in timestamp_decoder.FORMATS.items():
            delta = when - epoch
            value = Decimal(delta.days * 86400 + delta.seconds) * units
            self.assertIn((name, when), timestamp_decoder.decode(value), name)

    def test_known_filetime(self):
        # 116444736000000000 is the Unix epoch expressed as a FILETIME.
        self.assertIn(("Windows FILETIME", datetime(1970, 1, 1, tzinfo=timezone.utc)),
                      timestamp_decoder.decode(Decimal(116444736000000000), first_year=1970))


class Indicators(unittest.TestCase):
    def test_extracts_defanged_and_ignores_noise(self):
        text = ("See hxxps://portal[.]bad[.]example/login, mail pay@supplier.example. From 203.0.113.77 and "
                "10.0.0.5, not 999.1.1.1. Opened invoice.pdf with powershell.exe. " + "a" * 64)
        found = set(ioc_extractor.extract(text))
        self.assertEqual(found, {
            ("url", "https://portal.bad.example/login"), ("domain", "portal.bad.example"),
            ("email", "pay@supplier.example"), ("ipv4", "203.0.113.77"), ("ipv4", "10.0.0.5"), ("sha256", "a" * 64)})
        self.assertNotIn(("ipv4", "10.0.0.5"), ioc_extractor.extract(text, include_private=False))

    def test_email_is_decoded_and_noise_ignored(self):
        text = ioc_extractor.read_email((SAMPLES / "phishing_email.eml").read_bytes())
        found = ioc_extractor.extract(text)
        # The tracking image is only inside the Base64 part.
        self.assertIn(("url", "https://supplier-invoices.example/t/9f2c.gif"), found)
        self.assertIn(("email", "billing-desk@invoice-support.example"), found)
        self.assertEqual(sum(kind == "sha256" for kind, _ in found), 1)
        domains = {value for kind, value in found if kind == "domain"}
        self.assertTrue(domains and all(value.endswith(".example") for value in domains), domains)

    def test_defang(self):
        self.assertEqual(ioc_extractor.defang("url", "https://a.example/x"), "hxxps://a[.]example/x")


class PowerShell(unittest.TestCase):
    def test_short_forms_nesting_and_junk(self):
        inner = "Write-Output 'hello'"
        outer = "powershell -enc " + encode(inner)
        for flag in ("-e", "-ec", "-enc", "-EncodedCommand", "/en"):
            self.assertEqual(powershell_decoder.decode_line(f"powershell.exe {flag} {encode(outer)}"), [outer, inner])
        self.assertEqual(powershell_decoder.decode_line("powershell -ExecutionPolicy RemoteSignedPolicy"), [])
        self.assertEqual(powershell_decoder.decode_line("app.exe -encoding AAAAAAAAAAAAAAAA"), [])

    def test_windows_export(self):
        lines = (SAMPLES / "security_4688.txt").read_text(encoding="utf-8").splitlines()
        decoded = [text for line in lines for text in powershell_decoder.decode_line(line)]
        self.assertEqual(sum("Win32_LogicalDisk" in text for text in decoded), 4)
        self.assertTrue(any(text.startswith("Copy-Item") for text in decoded))

    def test_traits(self):
        self.assertEqual(powershell_decoder.traits("iex (New-Object Net.WebClient)"),
                         ["downloads content", "runs text as code"])


class Logons(unittest.TestCase):
    def checks(self, rows, **options):
        text = "time,user,source_ip,result\n" + "\n".join(rows)
        return [f[1] for f in logon_triage.triage(logon_triage.load(io.StringIO(text)), **options)]

    def test_failures_then_success(self):
        rows = [f"2026-01-05T09:0{i}:00Z,amina,10.0.0.1,failure" for i in range(5)]
        self.assertEqual(self.checks(rows + ["2026-01-05T09:06:00Z,amina,10.0.0.1,success"]), ["failures then success"])
        self.assertEqual(self.checks(rows + ["2026-01-05T10:00:00Z,amina,10.0.0.1,success"]), [])

    def test_spray_is_reported_once(self):
        rows = [f"2026-01-05T09:0{i}:00Z,user{i},203.0.113.9,failure" for i in range(8)]
        self.assertEqual(self.checks(rows), ["password spray"])

    def test_new_source_and_hours_use_local_time(self):
        zone = timestamp_decoder.parse_offset("+03:00")
        rows = ["2026-01-05T05:00:00Z,amina,10.0.0.1,success", "2026-01-05T17:00:00Z,amina,203.0.113.9,success"]
        self.assertEqual(self.checks(rows, zone=zone), ["new source", "out of hours"])

    def test_entra_export_singles_out_the_attack(self):
        with open(SAMPLES / "entra_signins.csv", newline="", encoding="utf-8") as handle:
            events = logon_triage.load(handle)
        findings = logon_triage.triage(events, timestamp_decoder.parse_offset("+03:00"))
        self.assertEqual(list(logon_triage.review_first(findings)), [("j.wambua@corp.example", "203.0.113.77")])
        self.assertIn(("password spray", "203.0.113.201"), {(f[1], f[3]) for f in findings})

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            logon_triage.load(io.StringIO("time,user\nx,y"))


if __name__ == "__main__":
    unittest.main()
