"""Leitura do arquivo .eml e extração do corpo."""

from __future__ import annotations

import email
from email import policy
from email.message import EmailMessage
from pathlib import Path


def load_email(path: str | Path) -> EmailMessage:
    with open(path, "rb") as fh:
        return email.message_from_binary_file(fh, policy=policy.default)


def load_email_bytes(data: bytes) -> EmailMessage:
    return email.message_from_bytes(data, policy=policy.default)


def _part_text(part: EmailMessage) -> str:
    try:
        return part.get_content()
    except (LookupError, KeyError, ValueError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", errors="replace")


def get_bodies(msg: EmailMessage) -> tuple[list[str], list[str]]:
    """Retorna (partes text/plain, partes text/html), ignorando anexos."""
    texts: list[str] = []
    htmls: list[str] = []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype == "text/plain":
            texts.append(_part_text(part))
        elif ctype == "text/html":
            htmls.append(_part_text(part))
    return texts, htmls
