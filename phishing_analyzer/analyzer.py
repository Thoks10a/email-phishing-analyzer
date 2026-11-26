"""Orquestra as verificações e monta o relatório."""

from __future__ import annotations

from collections.abc import Iterable
from email.message import EmailMessage
from pathlib import Path

from .checks import (
    check_attachments,
    check_authentication,
    check_headers,
    check_links,
    check_lookalikes,
    check_origin,
    extract_links,
    iter_attachments,
    parse_hops,
)
from .models import Report
from .parser import get_bodies, load_email
from .utils import domain_of, parse_address


def analyze_message(msg: EmailMessage, source: str = "<memória>",
                    protected_domains: Iterable[str] = ()) -> Report:
    protected = [d.strip().lower() for d in protected_domains if d.strip()]
    _, from_addr = parse_address(msg.get("From"))

    texts, htmls = get_bodies(msg)
    urls, anchors = extract_links(texts, htmls)
    attachments = list(iter_attachments(msg))
    hops = parse_hops(msg)

    report = Report(
        source=source,
        subject=str(msg.get("Subject", "")),
        sender=str(msg.get("From", "")),
        recipient=str(msg.get("To", "")),
        date=str(msg.get("Date", "")),
        urls=urls,
        attachments=attachments,
        hops=hops,
    )
    report.findings += check_authentication(msg)
    report.findings += check_headers(msg)
    report.findings += check_links(urls, anchors)
    report.findings += check_lookalikes(domain_of(from_addr), urls, protected)
    report.findings += check_attachments(attachments)
    report.findings += check_origin(hops)
    return report


def analyze_file(path: str | Path, protected_domains: Iterable[str] = ()) -> Report:
    return analyze_message(load_email(path), source=str(path), protected_domains=protected_domains)
