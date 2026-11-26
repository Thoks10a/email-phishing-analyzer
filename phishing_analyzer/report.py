"""Formatação do relatório em texto (terminal) ou JSON."""

from __future__ import annotations

import json
import textwrap

from .models import Report, Severity
from .utils import defang_url

WIDTH = 78

COLORS = {
    Severity.HIGH: "\033[91m",
    Severity.MEDIUM: "\033[93m",
    Severity.LOW: "\033[96m",
    Severity.INFO: "\033[90m",
}
VERDICT_COLORS = {"ALTO RISCO": "\033[91m", "SUSPEITO": "\033[93m", "BAIXO RISCO": "\033[92m"}
BOLD = "\033[1m"
RESET = "\033[0m"


def _paint(text: str, code: str, color: bool) -> str:
    return f"{code}{text}{RESET}" if color else text


def format_text(report: Report, color: bool = True, show_info: bool = True) -> str:
    out: list[str] = []
    out.append("=" * WIDTH)
    for label, value in (
        ("Arquivo", report.source),
        ("Assunto", report.subject),
        ("De", report.sender),
        ("Para", report.recipient),
        ("Data", report.date),
    ):
        out.append(f"{label:<8}: {value}")
    out.append("-" * WIDTH)
    verdict = f"VEREDITO: {report.verdict} (pontuação {report.score})"
    out.append(_paint(verdict, BOLD + VERDICT_COLORS[report.verdict], color))
    out.append("-" * WIDTH)

    findings = [f for f in report.sorted_findings() if show_info or f.severity is not Severity.INFO]
    for f in findings:
        tag = _paint(f"[{f.severity.label:<5}]", COLORS[f.severity], color)
        out.append(f"{tag} {f.category} | {f.title}")
        if f.detail:
            out.extend(textwrap.wrap(f.detail, WIDTH - 8, initial_indent=" " * 8,
                                     subsequent_indent=" " * 8, break_on_hyphens=False))

    if report.urls:
        out.append("")
        out.append(f"Links encontrados ({len(report.urls)}):")
        out.extend(f"  - {defang_url(u)}" for u in report.urls)

    if report.attachments:
        out.append("")
        out.append(f"Anexos ({len(report.attachments)}):")
        for a in report.attachments:
            out.append(f"  - {a.filename}  [{a.content_type}, {a.size} bytes]")
            out.append(f"    SHA256: {a.sha256}")

    if report.hops:
        out.append("")
        out.append("Caminho (do servidor mais recente para o mais antigo):")
        for i, hop in enumerate(report.hops, 1):
            out.extend(textwrap.wrap(hop, WIDTH - 6, initial_indent=f"  {i}. ",
                                     subsequent_indent="     "))
    out.append("=" * WIDTH)
    return "\n".join(out)


def format_json(reports: list[Report]) -> str:
    data = [r.to_dict() for r in reports]
    return json.dumps(data[0] if len(data) == 1 else data, ensure_ascii=False, indent=2)
