"""Domínios que imitam domínios protegidos (typosquatting).

O analista informa os domínios que quer proteger (o da própria empresa, de um
banco parceiro etc.) com --protect. A verificação compara o remetente e cada
link com essa lista.
"""

from __future__ import annotations

from difflib import SequenceMatcher

from ..models import Finding, Severity
from ..utils import base_domain, defang_url, url_host

CATEGORY = "Domínio parecido"

# Trocas de caracteres comuns em domínios falsos.
HOMOGLYPHS = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "rn": "m", "vv": "w"}

SIMILARITY_THRESHOLD = 0.85
MIN_BRAND_LENGTH = 4


def _normalize(label: str) -> str:
    label = label.lower()
    for fake, real in HOMOGLYPHS.items():
        label = label.replace(fake, real)
    return label.replace("-", "")


def lookalike_reason(host: str, protected: str) -> str | None:
    """Explica por que `host` imita `protected`, ou devolve None."""
    host_base = base_domain(host)
    protected_base = base_domain(protected)
    if not host_base or host_base == protected_base:
        return None

    brand = protected_base.split(".")[0]
    candidate = host_base.split(".")[0]

    if _normalize(candidate) == _normalize(brand):
        return "troca de caracteres parecidos (ex.: 1 no lugar de l)"
    if len(brand) >= MIN_BRAND_LENGTH and brand in candidate:
        return f"contém o nome '{brand}' com acréscimos"
    if len(brand) >= MIN_BRAND_LENGTH and brand in host.split(host_base)[0]:
        return f"usa '{brand}' como subdomínio de outro domínio"
    if SequenceMatcher(None, candidate, brand).ratio() >= SIMILARITY_THRESHOLD:
        return "grafia muito parecida"
    return None


def check_lookalikes(from_domain: str, urls: list[str], protected: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if not protected:
        return findings

    targets: list[tuple[str, str]] = []
    if from_domain:
        targets.append(("Remetente", from_domain))
    for url in urls:
        host = url_host(url)
        if host:
            targets.append(("Link", url))

    seen: set[tuple[str, str]] = set()
    for kind, value in targets:
        host = value if kind == "Remetente" else url_host(value)
        for domain in protected:
            reason = lookalike_reason(host, domain)
            if reason and (host, domain) not in seen:
                seen.add((host, domain))
                shown = value if kind == "Remetente" else defang_url(value)
                findings.append(Finding(
                    CATEGORY, Severity.HIGH, f"{kind} imita {domain}",
                    f"{shown}: {reason}.",
                ))
    return findings
