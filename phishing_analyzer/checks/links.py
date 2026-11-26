"""Extração e análise dos links do corpo do e-mail."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ..models import Finding, Severity
from ..utils import base_domain, defang_url, is_ip, url_host

CATEGORY = "Links"

URL_RE = re.compile(r"""https?://[^\s<>"'`)\]]+""", re.IGNORECASE)
DOMAIN_TEXT_RE = re.compile(r"^(?:https?://)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/:?#]\S*)?$", re.IGNORECASE)

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "ow.ly",
    "rebrand.ly", "buff.ly", "shorturl.at", "rb.gy", "tiny.cc", "encurtador.com.br",
}

# TLDs que aparecem com frequência em campanhas de phishing.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga",
    "work", "support", "country", "rest", "cam", "icu", "buzz",
}


class _AnchorParser(HTMLParser):
    """Coleta pares (href, texto visível) de cada <a>."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = (dict(attrs).get("href") or "").strip()
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.anchors.append((self._href, " ".join("".join(self._text).split())))
            self._href = None


def extract_links(texts: list[str], htmls: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Retorna (URLs únicas na ordem em que aparecem, âncoras HTML)."""
    found: list[str] = []
    anchors: list[tuple[str, str]] = []

    for html in htmls:
        parser = _AnchorParser()
        parser.feed(html)
        anchors.extend(parser.anchors)
        found.extend(href for href, _ in parser.anchors if href.lower().startswith(("http://", "https://")))
        found.extend(URL_RE.findall(html))
    for text in texts:
        found.extend(URL_RE.findall(text))

    unique: list[str] = []
    for url in found:
        url = url.rstrip(".,;:!?")
        if url not in unique:
            unique.append(url)
    return unique, anchors


def _anchor_mismatches(anchors: list[tuple[str, str]]) -> list[Finding]:
    findings = []
    for href, text in anchors:
        match = DOMAIN_TEXT_RE.match(text)
        href_host = url_host(href)
        if not match or not href_host:
            continue
        shown_host = match.group(1).lower()
        if base_domain(shown_host) != base_domain(href_host):
            findings.append(Finding(
                CATEGORY, Severity.HIGH, "Texto do link diferente do destino",
                f'O link mostra "{text}", mas leva para {defang_url(href)}.',
            ))
    return findings


def check_links(urls: list[str], anchors: list[tuple[str, str]]) -> list[Finding]:
    findings = _anchor_mismatches(anchors)

    for url in urls:
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        host = (parts.hostname or "").lower()
        if not host:
            continue
        shown = defang_url(url)

        if "@" in parts.netloc:
            findings.append(Finding(
                CATEGORY, Severity.HIGH, "URL com '@' no endereço",
                f"{shown}: tudo antes do @ é ignorado pelo navegador; o destino real é {host}.",
            ))
        if is_ip(host):
            findings.append(Finding(
                CATEGORY, Severity.HIGH, "Link aponta para um endereço IP",
                f"{shown}: serviços legítimos quase sempre usam um nome de domínio.",
            ))
        if "xn--" in host:
            findings.append(Finding(
                CATEGORY, Severity.HIGH, "Domínio em punycode (possível homógrafo)",
                f"{shown}: o domínio usa caracteres de outros alfabetos, que podem "
                "parecer idênticos às letras latinas.",
            ))
        if host in URL_SHORTENERS or base_domain(host) in URL_SHORTENERS:
            findings.append(Finding(
                CATEGORY, Severity.MEDIUM, "Encurtador de URL",
                f"{shown}: o destino final fica escondido.",
            ))
        if not is_ip(host) and host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            findings.append(Finding(
                CATEGORY, Severity.MEDIUM, "TLD frequente em phishing",
                f"{shown}: o domínio termina em .{host.rsplit('.', 1)[-1]}.",
            ))
        if not is_ip(host) and host.count(".") >= 4:
            findings.append(Finding(
                CATEGORY, Severity.LOW, "Muitos subdomínios",
                f"{shown}: nomes longos costumam esconder o domínio real no final.",
            ))
        if parts.scheme.lower() == "http":
            findings.append(Finding(
                CATEGORY, Severity.LOW, "Link sem HTTPS",
                f"{shown}: dados enviados por esse link trafegam sem criptografia.",
            ))

    return findings
