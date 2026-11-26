"""Estruturas de dados usadas em toda a análise."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

# Limites da pontuação para o veredito final.
HIGH_RISK_THRESHOLD = 8
SUSPICIOUS_THRESHOLD = 3


class Severity(Enum):
    """Gravidade de um achado. O segundo valor é o peso na pontuação."""

    INFO = ("INFO", 0)
    LOW = ("BAIXO", 1)
    MEDIUM = ("MÉDIO", 3)
    HIGH = ("ALTO", 5)

    def __init__(self, label: str, weight: int) -> None:
        self.label = label
        self.weight = weight


@dataclass
class Finding:
    """Um sinal encontrado no e-mail (bom ou ruim)."""

    category: str
    severity: Severity
    title: str
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity.name,
            "weight": self.severity.weight,
            "title": self.title,
            "detail": self.detail,
        }


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass
class Report:
    """Resultado completo da análise de um e-mail."""

    source: str
    subject: str = ""
    sender: str = ""
    recipient: str = ""
    date: str = ""
    findings: list[Finding] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    hops: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return sum(f.severity.weight for f in self.findings)

    @property
    def verdict(self) -> str:
        if self.score >= HIGH_RISK_THRESHOLD:
            return "ALTO RISCO"
        if self.score >= SUSPICIOUS_THRESHOLD:
            return "SUSPEITO"
        return "BAIXO RISCO"

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.severity.weight, reverse=True)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "subject": self.subject,
            "from": self.sender,
            "to": self.recipient,
            "date": self.date,
            "score": self.score,
            "verdict": self.verdict,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "urls": self.urls,
            "attachments": [a.to_dict() for a in self.attachments],
            "received_hops": self.hops,
        }
