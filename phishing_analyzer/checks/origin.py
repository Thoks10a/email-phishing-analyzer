"""Caminho da mensagem (cabeçalhos Received) e IP de origem."""

from __future__ import annotations

import ipaddress
import re
from email.message import EmailMessage

from ..models import Finding, Severity

CATEGORY = "Origem"

IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")

# Redes internas, que não identificam o remetente externo.
INTERNAL_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")
]


def parse_hops(msg: EmailMessage) -> list[str]:
    """Cabeçalhos Received, do mais recente (topo) para o mais antigo."""
    return [" ".join(str(h).split()) for h in msg.get_all("Received") or []]


def _is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in net for net in INTERNAL_NETWORKS)


def origin_ip(hops: list[str]) -> str | None:
    """Primeiro IP externo na parte "from" do salto mais antigo para o mais novo."""
    for hop in reversed(hops):
        from_part = hop.split(" by ", 1)[0]
        for ip in IPV4_RE.findall(from_part):
            if not _is_internal(ip):
                return ip
    return None


def check_origin(hops: list[str]) -> list[Finding]:
    if not hops:
        return [Finding(CATEGORY, Severity.LOW, "Sem cabeçalhos Received",
                        "Não é possível reconstruir o caminho da mensagem.")]
    findings = [Finding(CATEGORY, Severity.INFO, f"{len(hops)} salto(s) entre servidores",
                        "Veja a lista completa na seção 'Caminho'.")]
    ip = origin_ip(hops)
    if ip:
        findings.append(Finding(
            CATEGORY, Severity.INFO, f"IP de origem provável: {ip}",
            "Consulte a reputação em AbuseIPDB ou VirusTotal antes de concluir a triagem.",
        ))
    return findings
