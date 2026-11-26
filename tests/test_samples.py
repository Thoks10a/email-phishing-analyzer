"""Testes de ponta a ponta com os e-mails da pasta samples/."""

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from phishing_analyzer import analyze_file
from phishing_analyzer.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


class SampleVerdictTests(unittest.TestCase):
    def test_phishing_bank(self):
        report = analyze_file(SAMPLES / "01_phishing_banco.eml", ["bancoexemplo.example"])
        self.assertEqual(report.verdict, "ALTO RISCO")
        titles = [f.title for f in report.findings]
        self.assertIn("DMARC=fail", titles)
        self.assertIn("Remetente imita bancoexemplo.example", titles)

    def test_legitimate_newsletter(self):
        report = analyze_file(SAMPLES / "02_legitimo_newsletter.eml", ["lojaexemplo.example"])
        self.assertEqual(report.verdict, "BAIXO RISCO")
        self.assertEqual(report.score, 0)

    def test_malicious_attachment_with_valid_auth(self):
        report = analyze_file(SAMPLES / "03_anexo_malicioso.eml")
        self.assertEqual(report.verdict, "ALTO RISCO")
        self.assertEqual(report.attachments[0].filename, "Fatura_2026-11.pdf.exe")

    def test_display_name_spoofing(self):
        report = analyze_file(SAMPLES / "04_spoofing_nome_exibicao.eml", ["empresa.example"])
        self.assertEqual(report.verdict, "ALTO RISCO")


class CliTests(unittest.TestCase):
    def test_json_output_for_folder(self):
        out = StringIO()
        with redirect_stdout(out):
            code = main([str(SAMPLES), "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(len(data), 4)
        self.assertEqual({d["verdict"] for d in data}, {"ALTO RISCO", "BAIXO RISCO"})

    def test_missing_file_returns_error(self):
        with redirect_stdout(StringIO()):
            self.assertEqual(main(["nao-existe.eml"]), 1)


if __name__ == "__main__":
    unittest.main()
