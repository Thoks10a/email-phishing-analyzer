"""Funções auxiliares para endereços, domínios e URLs."""

from __future__ import annotations

import ipaddress
from email.utils import parseaddr
from urllib.parse import urlsplit

# Sufixos com dois níveis, em que o domínio "da organização" tem três rótulos.
# Uma lista completa seria a Public Suffix List; esta cobre os casos mais comuns.
MULTI_LEVEL_SUFFIXES = {
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "jus.br", "mil.br",
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "com.ar", "com.mx", "co.jp", "co.nz", "co.za", "com.pt",
}


def parse_address(value: object) -> tuple[str, str]:
    """Separa '"Nome" <user@dominio>' em (nome, endereço em minúsculas)."""
    if value is None:
        return "", ""
    name, addr = parseaddr(str(value))
    return name.strip(), addr.strip().lower()


def domain_of(address: str) -> str:
    address = address.strip().strip("<>").lower()
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1]


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def base_domain(host: str) -> str:
    """Domínio organizacional: 'mail.empresa.com.br' -> 'empresa.com.br'."""
    host = host.lower().strip(".")
    if not host or is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def defang_url(url: str) -> str:
    """Deixa a URL "não clicável" para relatórios: hxxps://site[.]com/caminho."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url.replace(".", "[.]")
    if not parts.netloc:
        return url
    scheme = parts.scheme.replace("http", "hxxp", 1)
    rest = url.split(parts.netloc, 1)[1]
    return f"{scheme}://{parts.netloc.replace('.', '[.]')}{rest}"
