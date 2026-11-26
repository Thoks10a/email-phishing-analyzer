"""Cada módulo deste pacote implementa um grupo de verificações independentes."""

from .attachments import check_attachments, iter_attachments
from .auth import check_authentication
from .headers import check_headers
from .links import check_links, extract_links
from .lookalike import check_lookalikes
from .origin import check_origin, parse_hops

__all__ = [
    "check_attachments",
    "iter_attachments",
    "check_authentication",
    "check_headers",
    "check_links",
    "extract_links",
    "check_lookalikes",
    "check_origin",
    "parse_hops",
]
