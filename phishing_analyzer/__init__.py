"""Analisador de cabeçalhos de e-mail para triagem de phishing."""

from .analyzer import analyze_file, analyze_message
from .models import Attachment, Finding, Report, Severity

__all__ = [
    "analyze_file",
    "analyze_message",
    "Attachment",
    "Finding",
    "Report",
    "Severity",
]

__version__ = "1.0.0"
