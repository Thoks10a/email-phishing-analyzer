"""SPF, DKIM e DMARC a partir do cabeçalho Authentication-Results.

A ferramenta não refaz as verificações (isso exigiria consultas DNS no momento
da entrega). Ela lê o resultado que o servidor de recebimento gravou no e-mail.
Só o Authentication-Results do topo é usado: ele foi adicionado pelo último
servidor da cadeia, normalmente o da própria organização. Cabeçalhos mais
abaixo podem ter sido escritos pelo próprio atacante.
"""

from __future__ import annotations

import re
from email.message import EmailMessage

from ..models import Finding, Severity

CATEGORY = "Autenticação"

AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)

SEVERITY_BY_RESULT = {
    "spf": {
        "pass": Severity.INFO,
        "fail": Severity.HIGH,
        "softfail": Severity.MEDIUM,
        "permerror": Severity.MEDIUM,
    },
    "dkim": {
        "pass": Severity.INFO,
        "fail": Severity.HIGH,
        "permerror": Severity.MEDIUM,
    },
    "dmarc": {
        "pass": Severity.INFO,
        "fail": Severity.HIGH,
        "permerror": Severity.MEDIUM,
    },
}

EXPLANATION = {
    "spf": "O SPF verifica se o servidor que entregou a mensagem tem permissão "
    "para enviar e-mails pelo domínio do envelope (Return-Path).",
    "dkim": "O DKIM verifica a assinatura criptográfica que o domínio remetente "
    "coloca na mensagem; uma falha indica alteração ou falsificação.",
    "dmarc": "O DMARC exige que SPF ou DKIM passem e estejam alinhados com o "
    "domínio visível no campo From; uma falha indica possível falsificação do remetente.",
}


def check_authentication(msg: EmailMessage) -> list[Finding]:
    findings: list[Finding] = []
    headers = msg.get_all("Authentication-Results") or []
    results: dict[str, str] = {}
    authserv = ""

    if headers:
        top = " ".join(str(headers[0]).split())
        authserv = top.split(";", 1)[0].strip()
        for mech, result in AUTH_RE.findall(top):
            results.setdefault(mech.lower(), result.lower())
        if len(headers) > 1:
            findings.append(Finding(
                CATEGORY, Severity.INFO,
                f"{len(headers)} cabeçalhos Authentication-Results",
                "Foi usado apenas o do topo, gravado pelo servidor mais próximo do destinatário.",
            ))

    if "spf" not in results:
        received_spf = msg.get("Received-SPF")
        if received_spf:
            results["spf"] = str(received_spf).split()[0].lower()

    if not results:
        return [Finding(
            CATEGORY, Severity.LOW,
            "Sem resultados de SPF/DKIM/DMARC",
            "O e-mail não traz Authentication-Results nem Received-SPF, então não "
            "dá para saber se o remetente foi verificado pelo servidor.",
        )]

    origin = f" (registrado por {authserv})" if authserv else ""
    for mech in ("spf", "dkim", "dmarc"):
        result = results.get(mech)
        if result is None:
            findings.append(Finding(
                CATEGORY, Severity.LOW, f"{mech.upper()} ausente",
                f"Não há resultado de {mech.upper()}{origin}. {EXPLANATION[mech]}",
            ))
            continue
        severity = SEVERITY_BY_RESULT[mech].get(result, Severity.LOW)
        if result == "pass":
            detail = f"Verificação aprovada{origin}."
        else:
            detail = f"Resultado '{result}'{origin}. {EXPLANATION[mech]}"
        findings.append(Finding(CATEGORY, severity, f"{mech.upper()}={result}", detail))

    return findings
