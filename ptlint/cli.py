"""Interface en ligne de commande : « pt-lint mes-configs/ »."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from . import __version__
from .checks import run_checks
from .model import Device, parse_device
from .network import Network
from .report import render_json, render_markdown, render_rules, render_text
from .rules import Severity

EXTENSIONS = {".txt", ".cfg", ".conf", ".config", ".ios", ".log"}

EPILOG = """exemples :
  pt-lint configs/                          analyse tous les .txt/.cfg du dossier
  pt-lint R1.txt R2.txt SW1.txt             analyse ces fichiers
  pt-lint configs/ -f markdown -o rapport.md   rapport Markdown (avec schéma)
  pt-lint configs/ --ignore SEC,DHCP008     ignore la famille SEC et la règle DHCP008
  pt-lint --list-rules                      liste toutes les règles

code de sortie : 0 = aucune erreur, 1 = au moins une erreur, 2 = problème d'utilisation
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pt-lint",
        description="Repère les erreurs classiques dans des configurations Cisco "
        "(Packet Tracer ou vrai matériel) : VLAN, trunks, DHCP, ACL, NAT, OSPF, SSH…",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="*", metavar="FICHIER_OU_DOSSIER",
                        help="fichiers de config (show running-config) ou dossiers à analyser")
    parser.add_argument("-f", "--format", choices=["text", "markdown", "json"], default="text",
                        help="format du rapport (défaut : text)")
    parser.add_argument("-o", "--output", metavar="FICHIER",
                        help="écrit le rapport dans ce fichier au lieu de l'afficher")
    parser.add_argument("--ignore", action="append", default=[], metavar="REGLES",
                        help="règles à ignorer, séparées par des virgules "
                             "(ex. SEC003,DHCP008, ou SEC pour toute la famille)")
    parser.add_argument("--min-severity", choices=["info", "attention", "erreur"], default="info",
                        help="n'affiche que les problèmes de cette gravité ou plus")
    parser.add_argument("--no-color", action="store_true", help="désactive les couleurs")
    parser.add_argument("--list-rules", action="store_true",
                        help="affiche la liste des règles vérifiées")
    parser.add_argument("--debug", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--version", action="version", version=f"pt-lint {__version__}")
    return parser


def _setup_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure:
            try:
                reconfigure(errors="replace")
            except (ValueError, OSError):
                pass


def collect_files(paths: Sequence[str]) -> Tuple[List[Path], List[str]]:
    files: List[Path] = []
    problems: List[str] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found = sorted(
                f for f in path.rglob("*")
                if f.is_file() and f.suffix.lower() in EXTENSIONS and not f.name.startswith(".")
            )
            if not found:
                problems.append(f"{raw} : aucun fichier .txt/.cfg dans ce dossier.")
            files.extend(found)
        elif path.is_file():
            files.append(path)
        else:
            problems.append(f"{raw} : fichier ou dossier introuvable.")
    return list(dict.fromkeys(files)), problems


def load_devices(files: Sequence[Path]) -> Tuple[List[Device], List[str]]:
    devices: List[Device] = []
    skipped: List[str] = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError as exc:
            skipped.append(f"{path} : lecture impossible ({exc.strerror}).")
            continue
        device = parse_device(text, str(path))
        if device.looks_valid:
            devices.append(device)
        else:
            skipped.append(f"{path.name} ignoré : ça ne ressemble pas à une config Cisco.")
    return devices, skipped


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    _setup_console()

    if args.list_rules:
        sys.stdout.write(render_rules(args.format))
        return 0
    if not args.paths:
        parser.print_usage(sys.stderr)
        print("pt-lint : indique au moins un fichier ou un dossier à analyser.", file=sys.stderr)
        return 2

    files, problems = collect_files(args.paths)
    for problem in problems:
        print(f"pt-lint : {problem}", file=sys.stderr)
    devices, skipped = load_devices(files)
    if not devices:
        print("pt-lint : aucune configuration Cisco trouvée.", file=sys.stderr)
        return 2

    net = Network(devices)
    ignore = [item.strip().upper() for chunk in args.ignore for item in chunk.split(",") if item.strip()]
    findings, crashes = run_checks(
        net, ignore=ignore, min_severity=Severity.from_text(args.min_severity), debug=args.debug
    )
    notes = skipped + net.notes + crashes

    if args.format == "markdown":
        report = render_markdown(net, findings, notes)
    elif args.format == "json":
        report = render_json(net, findings, notes)
    else:
        color = (
            not args.no_color
            and not args.output
            and "NO_COLOR" not in os.environ
            and hasattr(sys.stdout, "isatty")
            and sys.stdout.isatty()
        )
        if color and os.name == "nt":
            os.system("")  # active les couleurs ANSI dans la console Windows
        width = min(shutil.get_terminal_size((100, 24)).columns, 120)
        report = render_text(net, findings, notes, color=color, width=width)

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
        errors = sum(1 for f in findings if f.severity == Severity.ERREUR)
        print(f"Rapport écrit dans {args.output} ({len(findings)} problème(s), dont {errors} erreur(s)).")
    else:
        sys.stdout.write(report)
    return 1 if any(f.severity == Severity.ERREUR for f in findings) else 0
