import unittest

from phishing_analyzer.checks import (
    check_attachments,
    check_authentication,
    check_headers,
    check_links,
    check_lookalikes,
    extract_links,
)
from phishing_analyzer.checks.origin import origin_ip
from phishing_analyzer.models import Attachment, Severity

from .helpers import make_email, titles


class AuthenticationTests(unittest.TestCase):
    def test_all_pass_is_info_only(self):
        msg = make_email({"Authentication-Results": "mx.example; spf=pass; dkim=pass; dmarc=pass"})
        findings = check_authentication(msg)
        self.assertEqual(titles(findings), ["SPF=pass", "DKIM=pass", "DMARC=pass"])
        self.assertTrue(all(f.severity is Severity.INFO for f in findings))

    def test_fail_results_are_high(self):
        msg = make_email({"Authentication-Results": "mx.example; spf=fail; dkim=fail; dmarc=fail"})
        self.assertTrue(all(f.severity is Severity.HIGH for f in check_authentication(msg)))

    def test_only_top_header_is_trusted(self):
        raw = (
            "Authentication-Results: mx.empresa.example; spf=fail; dkim=none; dmarc=fail\r\n"
            "Authentication-Results: falso.example; spf=pass; dkim=pass; dmarc=pass\r\n"
            "From: a@b.example\r\n\r\nx"
        )
        from phishing_analyzer.parser import load_email_bytes
        findings = check_authentication(load_email_bytes(raw.encode()))
        self.assertIn("SPF=fail", titles(findings))
        self.assertNotIn("SPF=pass", titles(findings))

    def test_falls_back_to_received_spf(self):
        msg = make_email({"Received-SPF": "softfail (dominio nao autoriza o IP)"})
        self.assertIn("SPF=softfail", titles(check_authentication(msg)))

    def test_missing_results(self):
        findings = check_authentication(make_email())
        self.assertEqual(titles(findings), ["Sem resultados de SPF/DKIM/DMARC"])

    def test_dkim_atps_is_not_confused_with_dkim(self):
        msg = make_email({"Authentication-Results": "mx.example; dkim-atps=neutral; dkim=pass"})
        self.assertIn("DKIM=pass", titles(check_authentication(msg)))


class HeaderTests(unittest.TestCase):
    def test_reply_to_other_domain(self):
        msg = make_email({"Reply-To": "golpe@outro.example"})
        self.assertIn("Reply-To de outro domínio", titles(check_headers(msg)))

    def test_reply_to_subdomain_is_fine(self):
        msg = make_email({"Reply-To": "sac@atendimento.loja.example"})
        self.assertNotIn("Reply-To de outro domínio", titles(check_headers(msg)))

    def test_display_name_spoofing(self):
        msg = make_email({"From": '"ceo@empresa.example" <ceo.empresa@webmail-gratis.example>'})
        self.assertIn("Nome de exibição imita outro endereço", titles(check_headers(msg)))

    def test_organization_name_on_freemail(self):
        msg = make_email({"From": '"Banco Exemplo Suporte" <banco.exemplo.suporte@gmail.com>'})
        self.assertIn("Nome de organização em e-mail gratuito", titles(check_headers(msg)))

    def test_urgency_terms_are_deduplicated(self):
        msg = make_email({"Subject": "URGENTE: verifique sua senha"})
        finding = next(f for f in check_headers(msg) if f.title.startswith("Assunto"))
        self.assertIn("urgente", finding.detail)
        self.assertNotIn("urgent,", finding.detail)

    def test_brazilian_second_level_domain(self):
        msg = make_email({"From": "a@mail.empresa.com.br", "Reply-To": "b@empresa.com.br"})
        self.assertNotIn("Reply-To de outro domínio", titles(check_headers(msg)))


class LinkTests(unittest.TestCase):
    def analyze(self, html):
        urls, anchors = extract_links([], [html])
        return check_links(urls, anchors)

    def test_anchor_text_mismatch(self):
        found = self.analyze('<a href="https://malicioso.example/x">https://banco.example</a>')
        self.assertIn("Texto do link diferente do destino", titles(found))

    def test_anchor_text_same_domain_is_fine(self):
        found = self.analyze('<a href="https://www.banco.example/x">banco.example</a>')
        self.assertNotIn("Texto do link diferente do destino", titles(found))

    def test_ip_url(self):
        self.assertIn("Link aponta para um endereço IP", titles(self.analyze("http://203.0.113.9/login")))

    def test_punycode(self):
        self.assertIn("Domínio em punycode (possível homógrafo)",
                      titles(self.analyze("https://xn--pypal-4ve.example/")))

    def test_shortener_and_at_sign(self):
        found = titles(self.analyze("https://bit.ly/abc https://banco.example@mal.example/"))
        self.assertIn("Encurtador de URL", found)
        self.assertIn("URL com '@' no endereço", found)

    def test_plain_text_urls_are_extracted_once(self):
        urls, _ = extract_links(["Veja https://a.example/x. E https://a.example/x"], [])
        self.assertEqual(urls, ["https://a.example/x"])


class LookalikeTests(unittest.TestCase):
    def test_digit_substitution(self):
        found = check_lookalikes("alerta@bancoexemp1o.example".split("@")[1], [], ["bancoexemplo.example"])
        self.assertEqual(titles(found), ["Remetente imita bancoexemplo.example"])

    def test_brand_in_subdomain(self):
        found = check_lookalikes("", ["https://bancoexemplo.login-seguro.example/"], ["bancoexemplo.example"])
        self.assertEqual(len(found), 1)

    def test_real_domain_is_not_flagged(self):
        found = check_lookalikes("bancoexemplo.example", ["https://www.bancoexemplo.example/"],
                                 ["bancoexemplo.example"])
        self.assertEqual(found, [])


class AttachmentTests(unittest.TestCase):
    def att(self, name):
        return Attachment(name, "application/octet-stream", 10, "0" * 64)

    def test_double_extension(self):
        found = titles(check_attachments([self.att("nota.pdf.exe")]))
        self.assertIn("Extensão dupla", found)
        self.assertIn("Anexo executável", found)

    def test_macro_document(self):
        self.assertEqual(titles(check_attachments([self.att("planilha.xlsm")])), ["Documento com macros"])

    def test_pdf_is_fine(self):
        self.assertEqual(check_attachments([self.att("relatorio.pdf")]), [])


class OriginTests(unittest.TestCase):
    def test_skips_internal_ips(self):
        hops = [
            "from mx (10.0.0.5) by mbx with SMTP",
            "from externo ([203.0.113.45]) by mx with ESMTP",
            "from estacao (192.168.1.20) by externo with SMTP",
        ]
        self.assertEqual(origin_ip(hops), "203.0.113.45")


if __name__ == "__main__":
    unittest.main()
