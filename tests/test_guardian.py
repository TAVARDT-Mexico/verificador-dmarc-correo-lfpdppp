import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import guardian


class TestDmarcSpfGuardian(unittest.TestCase):
    def test_normalize_domain_handles_full_urls(self):
        self.assertEqual(guardian.normalize_domain("https://su-dominio.com.mx/path"), "su-dominio.com.mx")
        self.assertEqual(guardian.normalize_domain("su-dominio.com.mx"), "su-dominio.com.mx")

    def test_full_compliant_domain_scores_100(self):
        dmarc = guardian.parse_dmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@su-dominio.com.mx"])
        spf = guardian.parse_spf(["v=spf1 include:_spf.google.com -all"])
        dkim = {"found": True, "raw": "v=DKIM1; k=rsa; p=MIGf...", "query": "google._domainkey.su-dominio.com.mx"}
        report = guardian.evaluate("su-dominio.com.mx", dmarc, spf, dkim, "google")
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A+")
        self.assertTrue(report["compliant"])

    def test_spf_plus_all_and_missing_dmarc_fail(self):
        spf = guardian.parse_spf(["v=spf1 +all"])
        report = guardian.evaluate("risk.example", None, spf, {"found": False}, "default")
        self.assertEqual(report["score"], 0)
        self.assertFalse(report["compliant"])
        md = guardian.format_markdown(report)
        self.assertIn("risk.example", md)

    def test_cli_help_exits_zero(self):
        cli_path = Path(__file__).resolve().parent.parent / "guardian.py"
        res = subprocess.run([sys.executable, str(cli_path), "--help"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
