from __future__ import annotations

from phishing_analyzer.parser import load_email_bytes

DEFAULT_HEADERS = {
    "From": "Loja <contato@loja.example>",
    "To": "cliente@empresa.example",
    "Subject": "Teste",
}


def make_email(headers: dict[str, str] | None = None, body: str = "Ola",
               content_type: str = "text/plain") -> object:
    """Monta um e-mail simples a partir de um dicionário de cabeçalhos."""
    merged = {**DEFAULT_HEADERS, **(headers or {})}
    lines = [f"{k}: {v}" for k, v in merged.items() if v is not None]
    lines += ["MIME-Version: 1.0", f'Content-Type: {content_type}; charset="utf-8"', "", body]
    return load_email_bytes("\r\n".join(lines).encode("utf-8"))


def titles(findings) -> list[str]:
    return [f.title for f in findings]
