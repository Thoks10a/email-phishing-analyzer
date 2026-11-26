"""Anexos: extensões perigosas e hash SHA-256 para consulta de IOC."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from email.message import EmailMessage
from pathlib import PurePosixPath

from ..models import Attachment, Finding, Severity

CATEGORY = "Anexos"

EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".com", ".pif", ".cpl", ".msi", ".bat", ".cmd", ".ps1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".lnk", ".jar", ".iso", ".img",
}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".jpeg", ".png"}


def iter_attachments(msg: EmailMessage) -> Iterator[Attachment]:
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if not filename and part.get_content_disposition() != "attachment":
            continue
        payload = part.get_payload(decode=True) or b""
        yield Attachment(
            filename=filename or "(sem nome)",
            content_type=part.get_content_type(),
            size=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
        )


def check_attachments(attachments: list[Attachment]) -> list[Finding]:
    findings: list[Finding] = []
    for att in attachments:
        suffixes = [s.lower() for s in PurePosixPath(att.filename).suffixes]
        last = suffixes[-1] if suffixes else ""

        if len(suffixes) >= 2 and last in EXECUTABLE_EXTENSIONS and suffixes[-2] in DOCUMENT_EXTENSIONS:
            findings.append(Finding(
                CATEGORY, Severity.HIGH, "Extensão dupla",
                f"{att.filename}: parece um {suffixes[-2]}, mas é um {last}. O Windows "
                "esconde a última extensão por padrão.",
            ))
        if last in EXECUTABLE_EXTENSIONS:
            findings.append(Finding(
                CATEGORY, Severity.HIGH, "Anexo executável",
                f"{att.filename} ({last}) pode rodar código ao ser aberto. SHA256: {att.sha256}",
            ))
        elif last in MACRO_EXTENSIONS:
            findings.append(Finding(
                CATEGORY, Severity.MEDIUM, "Documento com macros",
                f"{att.filename}: macros são um vetor comum de malware. SHA256: {att.sha256}",
            ))
        elif last in ARCHIVE_EXTENSIONS:
            findings.append(Finding(
                CATEGORY, Severity.LOW, "Arquivo compactado",
                f"{att.filename}: arquivos compactados podem esconder executáveis do antivírus do gateway.",
            ))
    return findings
