"""Mise en forme des résultats : terminal, Markdown (avec schéma Mermaid) et JSON."""
from __future__ import annotations

import json
import re
import textwrap
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Sequence, Set

from . import __version__, ios
from .checks import Finding
from .network import Network
from .rules import ALL_RULES, CATEGORIES, Severity

SYMBOLS = {Severity.ERREUR: "✖", Severity.ATTENTION: "▲", Severity.INFO: "●"}
COLORS = {Severity.ERREUR: "31;1", Severity.ATTENTION: "33;1", Severity.INFO: "36"}
PLURALS = {Severity.ERREUR: "erreurs", Severity.ATTENTION: "attentions", Severity.INFO: "infos"}


class _Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled and text else text


def _group(findings: Sequence[Finding]):
    by_device: Dict[str, List[Finding]] = defaultdict(list)
    shared: List[Finding] = []
    for item in findings:
        if item.scope == "device" and item.devices:
            by_device[item.devices[0]].append(item)
        else:
            shared.append(item)
    return by_device, shared


def _count_words(findings: Sequence[Finding]) -> List[str]:
    counts = Counter(item.severity for item in findings)
    words = []
    for severity in (Severity.ERREUR, Severity.ATTENTION, Severity.INFO):
        count = counts.get(severity, 0)
        word = PLURALS[severity] if count > 1 else severity.label
        words.append(f"{count} {word}")
    return words


# ---------------------------------------------------------------------------
# Terminal
# ---------------------------------------------------------------------------


def _text_finding(item: Finding, style: _Style, width: int) -> List[str]:
    severity = item.severity
    head = f"  {SYMBOLS[severity]} {severity.label:<9}  {item.rule:<8} "
    indent = " " * len(head)
    body = textwrap.wrap(item.message, width=max(30, width - len(head))) or [""]
    colored_head = (
        "  "
        + style(f"{SYMBOLS[severity]} {severity.label:<9}", COLORS[severity])
        + "  "
        + style(f"{item.rule:<8}", "2")
        + " "
    )
    lines = [colored_head + body[0]] + [indent + part for part in body[1:]]
    if item.fix:
        fix_lines = item.fix.split("\n")
        lines.append(indent + style("→ " + fix_lines[0], "32"))
        lines.extend(indent + style("  " + extra, "32") for extra in fix_lines[1:])
    return lines


def render_text(net: Network, findings: Sequence[Finding], notes: Sequence[str] = (),
                color: bool = False, width: int = 100) -> str:
    style = _Style(color)
    out: List[str] = []
    inventory = ", ".join(f"{dev.name} ({dev.kind})" for dev in net)
    out.append(style(f"pt-lint {__version__}", "1") + f" · {len(net.devices)} équipement(s) : {inventory}")
    out.append("")
    by_device, shared = _group(findings)
    involved = {name for item in shared for name in item.devices}
    for dev in net:
        items = by_device.get(dev.name, [])
        header = style(dev.name, "1") + style(f"  ({dev.kind} · {Path(dev.source).name})", "2")
        if not items:
            if dev.name in involved:
                out.append(header + "  " + style("→ voir « Entre équipements »", "2"))
            else:
                out.append(header + "  " + style("✔ rien à signaler", "32"))
            continue
        out.append(header)
        for item in items:
            out.extend(_text_finding(item, style, width))
        out.append("")
    if shared:
        out.append(style("Entre équipements", "1"))
        for item in shared:
            out.extend(_text_finding(item, style, width))
        out.append("")
    elif out[-1] != "":
        out.append("")
    for note in notes:
        out.extend(textwrap.wrap(note, width=width, initial_indent=style("note : ", "2"),
                                 subsequent_indent="       "))
    if notes:
        out.append("")
    if findings:
        counts = Counter(item.severity for item in findings)
        parts = []
        for severity, words in zip((Severity.ERREUR, Severity.ATTENTION, Severity.INFO),
                                   _count_words(findings)):
            parts.append(style(words, COLORS[severity] if counts.get(severity) else "2"))
        out.append("Résultat : " + " · ".join(parts))
    else:
        out.append(style("✔ Aucun problème détecté.", "32;1"))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", "<br>")


def _fix_cell(fix: str) -> str:
    if not fix:
        return ""
    return "<br>".join(f"`{line.replace('|', '¦')}`" for line in fix.split("\n") if line.strip())


def _mermaid_id(name: str, used: Dict[str, str]) -> str:
    if name in used:
        return used[name]
    # préfixe « n_ » : évite les mots réservés de Mermaid (end, graph…)
    base = "n_" + re.sub(r"\W", "_", name)
    candidate, index = base, 2
    while candidate in used.values():
        candidate, index = f"{base}_{index}", index + 1
    used[name] = candidate
    return candidate


def mermaid_diagram(net: Network, findings: Sequence[Finding]) -> List[str]:
    """Schéma de la topologie (CDP + liens IP entre routeurs) ; liens en erreur en rouge."""
    ids: Dict[str, str] = {}
    lines = ["```mermaid", "graph LR"]
    for dev in net:
        node = _mermaid_id(dev.name, ids)
        if dev.kind == "routeur":
            lines.append(f'    {node}(["{dev.name}"])')
        elif dev.kind == "switch L3":
            lines.append(f'    {node}{{{{"{dev.name}"}}}}')
        else:
            lines.append(f'    {node}["{dev.name}"]')
    bad_links: Set[frozenset] = {
        item.link for item in findings if item.link and item.severity == Severity.ERREUR
    }
    edge = 0
    styles: List[str] = []
    linked_pairs = set()
    for link in net.links:
        a, b = _mermaid_id(link.a[0], ids), _mermaid_id(link.b[0], ids)
        label = f"{ios.short_ifname(link.a[1])} ↔ {ios.short_ifname(link.b[1])}"
        lines.append(f'    {a} ---|"{label}"| {b}')
        if link.key in bad_links:
            styles.append(f"    linkStyle {edge} stroke:#d73a49,stroke-width:3px")
        linked_pairs.add(frozenset((link.a[0], link.b[0])))
        edge += 1
    for (dev1, itf1), (dev2, itf2), subnet in net.l3_adjacencies():
        pair = frozenset((dev1.name, dev2.name))
        if pair in linked_pairs:
            continue
        linked_pairs.add(pair)
        a, b = _mermaid_id(dev1.name, ids), _mermaid_id(dev2.name, ids)
        lines.append(f'    {a} ---|"{subnet}"| {b}')
        key = frozenset({(dev1.name, itf1.name), (dev2.name, itf2.name)})
        if key in bad_links:
            styles.append(f"    linkStyle {edge} stroke:#d73a49,stroke-width:3px")
        edge += 1
    for ext in net.external_links:
        a = _mermaid_id(ext.device, ids)
        b = _mermaid_id("ext:" + ext.neighbor, ids)
        lines.append(f'    {b}["{ext.neighbor}"]:::externe')
        lines.append(f'    {a} -.-|"{ios.short_ifname(ext.interface)}"| {b}')
        edge += 1
    lines.extend(styles)
    lines.append("    classDef externe stroke-dasharray: 4 3,color:#777")
    lines.append("```")
    return lines


def _findings_table(items: Sequence[Finding]) -> List[str]:
    lines = ["| Gravité | Règle | Problème | Correction proposée |", "|---|---|---|---|"]
    for item in items:
        severity = f"{SYMBOLS[item.severity]} {item.severity.label}"
        lines.append(
            f"| {severity} | `{item.rule}` | {_cell(item.message)} | {_fix_cell(item.fix)} |"
        )
    return lines


def _addressing_table(net: Network) -> List[str]:
    lines = [
        "| Équipement | Interface | Adresse IP | Réseau | VLAN | Description | État |",
        "|---|---|---|---|---|---|---|",
    ]
    for dev in net:
        for itf in sorted(dev.interfaces.values(), key=lambda i: ios.natural_key(i.name)):
            vlan = itf.dot1q_vlan or itf.svi_vlan or ""
            state = "éteinte" if dev.is_down(itf) else "active"
            addresses = [a.with_prefixlen for a in itf.addresses]
            if itf.dhcp_client:
                addresses.append("DHCP")
            for index, addr in enumerate(addresses):
                network = str(itf.addresses[index].network) if index < len(itf.addresses) else ""
                lines.append(
                    f"| {dev.name} | {itf.short} | {addr} | {network} | {vlan} | "
                    f"{_cell(itf.description)} | {state} |"
                )
    return lines


def render_markdown(net: Network, findings: Sequence[Finding], notes: Sequence[str] = ()) -> str:
    out: List[str] = ["# Rapport pt-lint", ""]
    out.append(
        f"Généré par **pt-lint {__version__}** · {len(net.devices)} équipement(s) analysé(s) · "
        + " · ".join(_count_words(findings))
    )
    out.append("")
    for note in notes:
        out.append(f"> **Note :** {note}")
        out.append("")

    out += [
        "## Équipements",
        "",
        "| Équipement | Type | Fichier | Problèmes | Sur des liens |",
        "|---|---|---|---|---|",
    ]
    by_device, shared = _group(findings)
    for dev in net:
        items = by_device.get(dev.name, [])
        counts = Counter(item.severity for item in items)
        on_links = sum(1 for item in shared if dev.name in item.devices)
        summary = " ".join(
            f"{SYMBOLS[s]} {counts[s]}" for s in (Severity.ERREUR, Severity.ATTENTION, Severity.INFO)
            if counts.get(s)
        ) or ("—" if on_links else "✔")
        out.append(
            f"| **{dev.name}** | {dev.kind} | `{Path(dev.source).name}` | {summary} | "
            f"{on_links or ''} |"
        )
    out.append("")

    if net.links or net.external_links or net.l3_adjacencies():
        out += ["## Topologie", ""]
        out += mermaid_diagram(net, findings)
        out += ["", "_Liens en rouge : au moins une erreur sur ce lien. Pointillés : voisins CDP "
                "qui ne sont pas dans les fichiers analysés._", ""]

    out += ["## Problèmes", ""]
    if not findings:
        out += ["✔ Aucun problème détecté.", ""]
    for dev in net:
        items = by_device.get(dev.name, [])
        if items:
            out += [f"### {dev.name}", ""] + _findings_table(items) + [""]
    if shared:
        out += ["### Entre équipements", ""] + _findings_table(shared) + [""]

    out += ["## Plan d'adressage", ""] + _addressing_table(net) + [""]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def render_json(net: Network, findings: Sequence[Finding], notes: Sequence[str] = ()) -> str:
    counts = Counter(item.severity for item in findings)
    data = {
        "tool": "pt-lint",
        "version": __version__,
        "devices": [
            {"name": dev.name, "hostname": dev.hostname, "kind": dev.kind, "file": dev.source}
            for dev in net
        ],
        "summary": {s.english: counts.get(s, 0) for s in (Severity.ERREUR, Severity.ATTENTION, Severity.INFO)},
        "notes": list(notes),
        "findings": [
            {
                "rule": item.rule,
                "severity": item.severity.english,
                "title": item.title,
                "devices": list(item.devices),
                "where": item.where,
                "message": item.message,
                "fix": item.fix,
            }
            for item in findings
        ],
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


# ---------------------------------------------------------------------------
# Liste des règles
# ---------------------------------------------------------------------------


def render_rules(fmt: str = "text") -> str:
    if fmt == "json":
        return json.dumps(
            [
                {"rule": r.id, "severity": r.severity.english, "category": r.category, "title": r.title}
                for r in ALL_RULES
            ],
            ensure_ascii=False,
            indent=2,
        ) + "\n"
    out: List[str] = []
    for category in CATEGORIES:
        rules = [r for r in ALL_RULES if r.category == category]
        if fmt == "markdown":
            out += [f"**{category}**", "", "| Règle | Gravité | Ce qui est vérifié |", "|---|---|---|"]
            out += [f"| `{r.id}` | {SYMBOLS[r.severity]} {r.severity.label} | {r.title} |" for r in rules]
            out.append("")
        else:
            out.append(category)
            out += [f"  {r.id:<9} {r.severity.label:<10} {r.title}" for r in rules]
            out.append("")
    return "\n".join(out)
