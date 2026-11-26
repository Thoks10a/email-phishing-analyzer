"""Interface de linha de comando."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .analyzer import analyze_file
from .report import format_json, format_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishing-analyzer",
        description="Analisa cabeçalhos, links e anexos de arquivos .eml e "
        "aponta sinais de phishing.",
    )
    parser.add_argument("paths", nargs="+", help="arquivos .eml ou pastas com arquivos .eml")
    parser.add_argument("--json", action="store_true", help="saída em JSON (para SIEM/SOAR ou scripts)")
    parser.add_argument("--protect", action="append", default=[], metavar="DOMINIO",
                        help="domínio a proteger contra imitações (pode repetir)")
    parser.add_argument("--no-color", action="store_true", help="desativa as cores no terminal")
    parser.add_argument("--hide-info", action="store_true", help="oculta os achados informativos")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def collect_files(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.glob("*.eml")))
        else:
            files.append(path)
    return files


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    files = collect_files(args.paths)
    if not files:
        print("Nenhum arquivo .eml encontrado.", file=sys.stderr)
        return 1

    if not sys.stdout.isatty() and hasattr(sys.stdout, "reconfigure"):
        # Ao redirecionar para arquivo, o Windows usaria cp1252; força UTF-8.
        sys.stdout.reconfigure(encoding="utf-8")

    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if color and os.name == "nt":
        os.system("")  # habilita códigos de cor ANSI no console do Windows

    reports = []
    exit_code = 0
    for file in files:
        try:
            reports.append(analyze_file(file, args.protect))
        except OSError as exc:
            print(f"Erro ao ler {file}: {exc}", file=sys.stderr)
            exit_code = 1

    if args.json:
        if reports:
            print(format_json(reports))
    else:
        print("\n\n".join(format_text(r, color=color, show_info=not args.hide_info) for r in reports))
    return exit_code
