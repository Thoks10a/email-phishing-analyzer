"""Inconsistências entre os campos de remetente e no assunto."""

from __future__ import annotations

import re
from email.message import EmailMessage

from ..models import Finding, Severity
from ..utils import base_domain, domain_of, parse_address

CATEGORY = "Cabeçalhos"

FREEMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "yahoo.com.br", "icloud.com", "aol.com", "gmx.com", "mail.com",
    "proton.me", "protonmail.com", "bol.com.br", "uol.com.br", "terra.com.br",
}

# Palavras que sugerem uma organização no nome de exibição.
ORGANIZATION_WORDS = (
    "banco", "bank", "suporte", "support", "segurança", "seguranca", "security",
    "financeiro", "helpdesk", "help desk", "administrador", "admin", "microsoft",
    "office 365", "receita", "correios", "pagamento", "cobrança", "cobranca",
)

URGENCY_WORDS = (
    "urgente", "imediat", "bloquead", "suspens", "expira", "verifique",
    "confirme", "senha", "último aviso", "ultimo aviso", "ação necessária",
    "acao necessaria", "urgent", "immediately", "suspended", "verify",
    "password", "final notice", "action required",
)

EMBEDDED_ADDRESS_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def _different_org(domain_a: str, domain_b: str) -> bool:
    return bool(domain_a and domain_b) and base_domain(domain_a) != base_domain(domain_b)


def check_headers(msg: EmailMessage) -> list[Finding]:
    findings: list[Finding] = []
    name, addr = parse_address(msg.get("From"))
    from_domain = domain_of(addr)

    if not from_domain:
        findings.append(Finding(
            CATEGORY, Severity.MEDIUM, "Remetente (From) ausente ou inválido",
            f"Valor encontrado: {msg.get('From', '(vazio)')!s}",
        ))

    _, reply_to = parse_address(msg.get("Reply-To"))
    if _different_org(domain_of(reply_to), from_domain):
        findings.append(Finding(
            CATEGORY, Severity.MEDIUM, "Reply-To de outro domínio",
            f"As respostas vão para {reply_to}, e não para {addr}. É uma técnica "
            "comum para receber a resposta da vítima em uma caixa do golpista.",
        ))

    _, return_path = parse_address(msg.get("Return-Path"))
    if _different_org(domain_of(return_path), from_domain):
        findings.append(Finding(
            CATEGORY, Severity.LOW, "Return-Path de outro domínio",
            f"O endereço de envelope é {return_path}. Pode ser normal em serviços de "
            "e-mail marketing, mas também aparece em remetentes falsificados.",
        ))

    embedded = EMBEDDED_ADDRESS_RE.search(name)
    if embedded and _different_org(embedded.group(1).lower(), from_domain):
        findings.append(Finding(
            CATEGORY, Severity.HIGH, "Nome de exibição imita outro endereço",
            f'O nome exibido é "{name}", mas o endereço real é {addr}. Muitos '
            "clientes de e-mail mostram só o nome.",
        ))

    if from_domain in FREEMAIL_DOMAINS and any(w in name.lower() for w in ORGANIZATION_WORDS):
        findings.append(Finding(
            CATEGORY, Severity.MEDIUM, "Nome de organização em e-mail gratuito",
            f'O nome "{name}" sugere uma empresa, mas o envio é de {from_domain}.',
        ))

    message_id = str(msg.get("Message-ID", "")).strip().strip("<>")
    if "@" in message_id and _different_org(message_id.rsplit("@", 1)[1], from_domain):
        findings.append(Finding(
            CATEGORY, Severity.LOW, "Message-ID de outro domínio",
            f"O Message-ID foi gerado em {message_id.rsplit('@', 1)[1]}, "
            f"diferente do remetente ({from_domain}).",
        ))

    subject = str(msg.get("Subject", "")).lower()
    hits = [w for w in URGENCY_WORDS if w in subject]
    # "urgent" já está contido em "urgente": mostra só o termo mais longo.
    hits = [w for w in hits if not any(w != other and w in other for other in hits)]
    if hits:
        findings.append(Finding(
            CATEGORY, Severity.LOW, "Assunto com linguagem de urgência",
            "Termos encontrados: " + ", ".join(hits),
        ))

    return findings
