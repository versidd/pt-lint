"""Lecture bas niveau des sorties Cisco IOS.

Ce module ne connaît rien au « sens » de la configuration. Il sait seulement :

* séparer un fichier en morceaux (running-config, show cdp neighbors,
  show vlan brief), même si on a copié-collé plusieurs commandes à la suite ;
* construire l'arbre des sections de la config (interface, router, line…) ;
* normaliser les noms d'interfaces (« Fas 0/1 » -> « FastEthernet0/1 »).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Noms d'interfaces
# ---------------------------------------------------------------------------

#: Types d'interfaces connus. L'ordre compte : en cas d'abréviation ambiguë
#: (« F », « T »…), le premier type qui correspond gagne.
IF_TYPES: Tuple[str, ...] = (
    "GigabitEthernet",
    "FastEthernet",
    "Serial",
    "Ethernet",
    "Loopback",
    "Vlan",
    "Port-channel",
    "TenGigabitEthernet",
    "Tunnel",
    "Dialer",
    "Virtual-Template",
    "Multilink",
    "Null",
    "BVI",
)

_SHORT_NAMES: Dict[str, str] = {
    "GigabitEthernet": "Gi",
    "FastEthernet": "Fa",
    "Serial": "Se",
    "Ethernet": "Et",
    "Loopback": "Lo",
    "Vlan": "Vlan",
    "Port-channel": "Po",
    "TenGigabitEthernet": "Te",
    "Tunnel": "Tu",
    "Dialer": "Di",
    "Virtual-Template": "Vt",
    "Multilink": "Mu",
    "Null": "Nu",
    "BVI": "BV",
}

#: Interfaces logiques (sans câble derrière).
LOGICAL_TYPES: Tuple[str, ...] = (
    "Loopback",
    "Vlan",
    "Port-channel",
    "Tunnel",
    "Dialer",
    "Virtual-Template",
    "Multilink",
    "Null",
    "BVI",
)

_IFNAME_RE = re.compile(r"^([A-Za-z][A-Za-z\-]*?)\s*(\d[\d/.:]*)$")


def normalize_ifname(name: str) -> str:
    """Renvoie le nom complet d'une interface.

    >>> normalize_ifname("Fas 0/1")
    'FastEthernet0/1'
    >>> normalize_ifname("gi0/0.10")
    'GigabitEthernet0/0.10'
    """
    text = name.strip()
    match = _IFNAME_RE.match(text)
    if not match:
        return text.replace(" ", "")
    prefix, number = match.group(1).lower(), match.group(2)
    for full in IF_TYPES:
        if full.lower().startswith(prefix):
            return full + number
    return match.group(1) + number


def short_ifname(name: str) -> str:
    """« GigabitEthernet0/0.10 » -> « Gi0/0.10 »."""
    for full in IF_TYPES:
        if name.startswith(full):
            return _SHORT_NAMES[full] + name[len(full):]
    return name


def is_subinterface(name: str) -> bool:
    return "." in name


def parent_ifname(name: str) -> str:
    return name.split(".", 1)[0]


def is_logical(name: str) -> bool:
    return name.startswith(LOGICAL_TYPES)


def natural_key(text: str) -> List[object]:
    """Clé de tri « naturelle » : Fa0/2 avant Fa0/10, R2 avant R10."""
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", text)]


# ---------------------------------------------------------------------------
# Listes de VLAN
# ---------------------------------------------------------------------------

ALL_VLANS = frozenset(range(1, 4095))


def parse_vlan_list(text: str) -> Set[int]:
    """« 10,20-22 » -> {10, 20, 21, 22}."""
    vlans: Set[int] = set()
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            low, high = part.split("-", 1)
            vlans.update(range(int(low), int(high) + 1))
        else:
            vlans.add(int(part))
    return vlans


def format_vlan_list(vlans: Iterable[int]) -> str:
    """{10, 20, 21, 22} -> « 10,20-22 »."""
    parts: List[str] = []
    start: Optional[int] = None
    prev = 0
    for vlan in sorted(set(vlans)):
        if start is None:
            start = prev = vlan
        elif vlan == prev + 1:
            prev = vlan
        else:
            parts.append(str(start) if start == prev else f"{start}-{prev}")
            start = prev = vlan
    if start is not None:
        parts.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(parts)


# ---------------------------------------------------------------------------
# Découpage d'un fichier en sections
# ---------------------------------------------------------------------------


@dataclass
class Sections:
    """Les morceaux utiles d'un fichier, triés par type de sortie."""

    config: List[Tuple[int, str]] = field(default_factory=list)
    cdp: List[str] = field(default_factory=list)
    vlan: List[str] = field(default_factory=list)


# « R1#show run », « SW1(config)#do sh cdp nei »…
_PROMPT_RE = re.compile(r"^(?P<host>[A-Za-z0-9][\w.\-]*)(?:\([^)]*\))?[#>](?P<cmd>.*)$")
_CMD_CONFIG_RE = re.compile(
    r"^(?:do\s+)?(?:sh\w*\s+(?:ru\w*|start\w*)|more\s+system:running-config|wr\w*\s+t\w*)",
    re.IGNORECASE,
)
_CMD_CDP_RE = re.compile(r"^(?:do\s+)?sh\w*\s+cdp\s+ne\w*", re.IGNORECASE)
_CMD_VLAN_RE = re.compile(r"^(?:do\s+)?sh\w*\s+vl\w*", re.IGNORECASE)

_CONFIG_START_RE = re.compile(
    r"^(?:Building configuration|Current configuration|version\s+\d|hostname\s+\S)"
)
_CDP_START_RE = re.compile(r"^(?:Capability Codes:|Device ID\s+Local Intrfce|Device ID\s*:)")
_VLAN_START_RE = re.compile(r"^VLAN\s+Name\s+Status\s+Ports")

_MORE_RE = re.compile(r"\s*--More--\s*")

# Mots qui commencent toujours une ligne de premier niveau dans une running-config.
_ALWAYS_TOP_LEVEL = frozenset(
    "interface router line hostname access-list vlan banner enable service username "
    "license snmp-server boot control-plane class-map policy-map route-map aaa vtp "
    "errdisable archive end".split()
)
_SECTION_STARTS = (
    "interface ",
    "router ",
    "line ",
    "ip dhcp pool ",
    "ip access-list ",
    "vlan ",
    "class-map ",
    "policy-map ",
    "route-map ",
    "key chain ",
)


def _mode_for_command(command: str) -> str:
    if _CMD_CONFIG_RE.match(command):
        return "config"
    if _CMD_CDP_RE.match(command):
        return "cdp"
    if _CMD_VLAN_RE.match(command):
        return "vlan"
    return "other"


def _guess_indent(content: str, prev_indent: int, prev_text: str) -> str:
    """Après un « --More-- », l'indentation est perdue : on la devine."""
    first = content.split()[0]
    if first in _ALWAYS_TOP_LEVEL:
        return content
    if prev_indent > 0 or prev_text.startswith(_SECTION_STARTS):
        return " " + content
    return content


def split_sections(text: str) -> Sections:
    """Sépare la running-config des sorties « show cdp neighbors » et « show vlan brief ».

    Marche avec un export de l'onglet Config de Packet Tracer (que de la config)
    comme avec un copier-coller de la CLI contenant plusieurs commandes.
    """
    sections = Sections()
    mode = "config"
    prev_indent, prev_text = 0, ""
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.replace("\r", "").replace("\t", " ").replace("\x08", "")
        if "--More--" in line:
            content = _MORE_RE.sub("", line).strip()
            if not content:
                continue
            line = _guess_indent(content, prev_indent, prev_text)
        line = line.rstrip()
        stripped = line.strip()
        if not stripped:
            continue
        if not line.startswith(" "):
            prompt = _PROMPT_RE.match(line)
            if prompt:
                mode = _mode_for_command(prompt.group("cmd").strip())
                continue
        if _CDP_START_RE.match(stripped):
            mode = "cdp"
        elif _VLAN_START_RE.match(stripped):
            mode = "vlan"
        elif mode != "config" and _CONFIG_START_RE.match(stripped):
            mode = "config"

        if mode == "config":
            sections.config.append((lineno, line))
            prev_indent = len(line) - len(line.lstrip(" "))
            prev_text = stripped
            if stripped == "end" and prev_indent == 0:
                mode = "other"
        elif mode == "cdp":
            sections.cdp.append(line)
        elif mode == "vlan":
            sections.vlan.append(line)
    return sections


# ---------------------------------------------------------------------------
# Arbre de la configuration
# ---------------------------------------------------------------------------


@dataclass
class Node:
    """Une ligne de config et ses sous-lignes (indentées)."""

    text: str
    lineno: int = 0
    children: List["Node"] = field(default_factory=list)

    def walk(self) -> Iterator["Node"]:
        for child in self.children:
            yield child
            yield from child.walk()


_SKIP_PREFIXES = (
    "Building configuration",
    "Current configuration",
    "Last configuration change",
    "NVRAM config last updated",
)
_BANNER_RE = re.compile(r"^banner\s+(\S+)\s*(.*)$")


def _banner_delimiter(rest: str) -> Optional[str]:
    """Délimiteur à attendre si la bannière continue sur les lignes suivantes."""
    if not rest:
        return None
    delimiter = "^C" if rest.startswith("^C") else rest[0]
    body = rest[len(delimiter):]
    return None if delimiter in body else delimiter


def build_tree(lines: Sequence[Tuple[int, str]]) -> Node:
    """Construit l'arbre des sections à partir de l'indentation."""
    root = Node("", 0)
    stack: List[Tuple[int, Node]] = [(-1, root)]
    banner_end: Optional[str] = None
    for lineno, line in lines:
        if banner_end is not None:
            if banner_end in line:
                banner_end = None
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("!") or stripped.startswith(_SKIP_PREFIXES):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if stripped == "end":
                continue
            banner = _BANNER_RE.match(stripped)
            if banner:
                banner_end = _banner_delimiter(banner.group(2))
                stack = [(-1, root)]
                root.children.append(Node(f"banner {banner.group(1)}", lineno))
                continue
        while stack[-1][0] >= indent:
            stack.pop()
        node = Node(stripped, lineno)
        stack[-1][1].children.append(node)
        stack.append((indent, node))
    return root


# ---------------------------------------------------------------------------
# show cdp neighbors (tableau ou « detail »)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CdpEntry:
    neighbor: str
    local_if: str
    remote_if: str
    platform: str = ""


_CDP_CAPABILITIES = frozenset("R T B S H I r P D C M s".split())
_ALPHA_RE = re.compile(r"^[A-Za-z][A-Za-z\-]*$")
_CDP_DETAIL_ID = re.compile(r"^Device ID\s*:\s*(\S+)")
_CDP_DETAIL_IF = re.compile(r"^Interface\s*:\s*([^,]+),\s*Port ID \(outgoing port\)\s*:\s*(.+)$")
_CDP_DETAIL_PLATFORM = re.compile(r"^Platform\s*:\s*([^,]+)")


def _parse_cdp_row(tokens: List[str]) -> Optional[CdpEntry]:
    """« R1  Fas 0/1  151  R  C1900  Gig 0/0 » -> CdpEntry."""
    if len(tokens) < 4:
        return None
    device, rest = tokens[0], tokens[1:]
    if len(rest) >= 2 and _ALPHA_RE.match(rest[0]) and rest[1][:1].isdigit():
        local, rest = rest[0] + rest[1], rest[2:]
    else:
        local, rest = rest[0], rest[1:]
    if not rest or not rest[0].isdigit():  # holdtime
        return None
    rest = rest[1:]
    while rest and rest[0] in _CDP_CAPABILITIES:
        rest = rest[1:]
    if not rest:
        return None
    if len(rest) >= 2 and _ALPHA_RE.match(rest[-2]) and rest[-1][:1].isdigit():
        port, platform = rest[-2] + rest[-1], rest[:-2]
    else:
        port, platform = rest[-1], rest[:-1]
    if not re.search(r"\d", local) or not re.search(r"\d", port):
        return None
    return CdpEntry(device, normalize_ifname(local), normalize_ifname(port), " ".join(platform))


def parse_cdp(lines: Sequence[str]) -> List[CdpEntry]:
    """Lit les voisins CDP (format tableau et format « detail »)."""
    entries: List[CdpEntry] = []
    in_table = False
    pending: Optional[str] = None
    detail_id: Optional[str] = None
    detail_platform = ""
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        match = _CDP_DETAIL_ID.match(stripped)
        if match:
            detail_id, detail_platform, in_table = match.group(1), "", False
            continue
        if detail_id is not None:
            match = _CDP_DETAIL_PLATFORM.match(stripped)
            if match:
                detail_platform = match.group(1).strip()
                continue
            match = _CDP_DETAIL_IF.match(stripped)
            if match:
                entries.append(
                    CdpEntry(
                        detail_id,
                        normalize_ifname(match.group(1)),
                        normalize_ifname(match.group(2)),
                        detail_platform,
                    )
                )
                continue
        if stripped.startswith("Device ID") and "Local Intrfce" in stripped:
            in_table, detail_id = True, None
            continue
        if not in_table:
            continue
        if stripped.startswith("Total cdp entries"):
            in_table = False
            continue
        tokens = stripped.split()
        if len(tokens) == 1 and not line.startswith(" "):
            pending = tokens[0]  # nom trop long : la suite est sur la ligne d'après
            continue
        if pending and line.startswith(" "):
            tokens = [pending] + tokens
        pending = None
        entry = _parse_cdp_row(tokens)
        if entry:
            entries.append(entry)
    return list(dict.fromkeys(entries))


# ---------------------------------------------------------------------------
# show vlan brief
# ---------------------------------------------------------------------------

_VLAN_ROW_RE = re.compile(
    r"^(\d{1,4})\s+(\S+)\s+(active|suspended|act/lshut|sus/lshut|act/ishut|sus/ishut|act/unsup)\b"
)


def parse_vlan_brief(lines: Sequence[str]) -> Dict[int, str]:
    """Renvoie {numéro de VLAN: nom} d'après « show vlan brief »."""
    vlans: Dict[int, str] = {}
    for line in lines:
        match = _VLAN_ROW_RE.match(line.strip())
        if match:
            vlans[int(match.group(1))] = match.group(2)
    return vlans
