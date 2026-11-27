"""ACL Cisco : lecture des lignes, wildcards, recouvrement entre lignes et simulation."""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, ip_network
from typing import FrozenSet, List, Optional, Sequence, Tuple

FULL = 0xFFFFFFFF

#: Protocoles reconnus dans les ACL étendues (None = « ip » = tous les protocoles).
PROTOCOLS = {
    "ip": None,
    "icmp": 1,
    "igmp": 2,
    "ipinip": 4,
    "tcp": 6,
    "udp": 17,
    "gre": 47,
    "esp": 50,
    "ahp": 51,
    "eigrp": 88,
    "ospf": 89,
    "nos": 94,
    "pim": 103,
    "pcp": 108,
}
TCP, UDP = 6, 17

#: Noms de ports affichés par IOS dans les ACL.
TCP_PORTS = {
    "bgp": 179, "chargen": 19, "cmd": 514, "daytime": 13, "discard": 9, "domain": 53,
    "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20, "gopher": 70,
    "hostname": 101, "ident": 113, "irc": 194, "klogin": 543, "kshell": 544,
    "login": 513, "lpd": 515, "msrpc": 135, "nntp": 119, "pim-auto-rp": 496,
    "pop2": 109, "pop3": 110, "smtp": 25, "sunrpc": 111, "tacacs": 49, "talk": 517,
    "telnet": 23, "time": 37, "uucp": 540, "whois": 43, "www": 80, "https": 443,
}
UDP_PORTS = {
    "biff": 512, "bootpc": 68, "bootps": 67, "discard": 9, "dnsix": 195, "domain": 53,
    "echo": 7, "isakmp": 500, "mobile-ip": 434, "nameserver": 42, "netbios-dgm": 138,
    "netbios-ns": 137, "netbios-ss": 139, "non500-isakmp": 4500, "ntp": 123,
    "pim-auto-rp": 496, "rip": 520, "snmp": 161, "snmptrap": 162, "sunrpc": 111,
    "syslog": 514, "tacacs": 49, "talk": 517, "tftp": 69, "time": 37, "who": 513,
    "xdmcp": 177,
}
_PORT_OPERATORS = ("eq", "neq", "lt", "gt", "range")
_IGNORED_EXTRAS = frozenset({"log", "log-input"})


def ip_to_int(text: str) -> Optional[int]:
    try:
        return int(IPv4Address(text))
    except ValueError:
        return None


def int_to_ip(value: int) -> str:
    return str(IPv4Address(value & FULL))


def is_contiguous(wildcard: int) -> bool:
    """Vrai si le wildcard correspond à un réseau (0.0.0.255, 0.0.15.255…)."""
    return (wildcard & (wildcard + 1)) == 0


def looks_like_mask(wildcard: int) -> bool:
    """Vrai si on a écrit un masque (255.255.255.0) à la place d'un wildcard."""
    return not is_contiguous(wildcard) and is_contiguous(~wildcard & FULL)


def kind_from_number(number: str) -> Optional[str]:
    """Type d'une ACL numérotée : 1-99 standard, 100-199 étendue…"""
    if not number.isdigit():
        return None
    value = int(number)
    if 1 <= value <= 99 or 1300 <= value <= 1999:
        return "standard"
    if 100 <= value <= 199 or 2000 <= value <= 2699:
        return "extended"
    return None


@dataclass(frozen=True)
class AddrSpec:
    """Une adresse + wildcard d'ACL (« any », « host X » ou « X W »)."""

    addr: int
    wildcard: int

    @property
    def is_any(self) -> bool:
        return self.wildcard == FULL

    def matches(self, ip: int) -> bool:
        keep = ~self.wildcard & FULL
        return (ip & keep) == (self.addr & keep)

    def covers(self, other: "AddrSpec") -> bool:
        """Vrai si toutes les adresses de ``other`` sont aussi dans ``self``."""
        keep = ~self.wildcard & FULL
        return (other.wildcard & keep) == 0 and (other.addr & keep) == (self.addr & keep)

    def __str__(self) -> str:
        if self.is_any:
            return "any"
        if self.wildcard == 0:
            return f"host {int_to_ip(self.addr)}"
        return f"{int_to_ip(self.addr)} {int_to_ip(self.wildcard)}"


ANY = AddrSpec(0, FULL)


def _merge(ranges: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    merged: List[Tuple[int, int]] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


@dataclass(frozen=True)
class PortSet:
    """Ensemble de ports TCP/UDP (eq, neq, lt, gt, range)."""

    ranges: Tuple[Tuple[int, int], ...]

    def contains(self, port: int) -> bool:
        return any(low <= port <= high for low, high in self.ranges)

    def covers(self, other: "PortSet") -> bool:
        merged = _merge(self.ranges)
        return all(
            any(low <= o_low and o_high <= high for low, high in merged)
            for o_low, o_high in other.ranges
        )


@dataclass
class Ace:
    """Une ligne (ACE) d'une ACL."""

    position: int
    action: str
    text: str
    ok: bool = True
    protocol: Optional[int] = None
    src: AddrSpec = ANY
    dst: AddrSpec = ANY
    src_ports: Optional[PortSet] = None
    dst_ports: Optional[PortSet] = None
    extras: FrozenSet[str] = frozenset()

    def covers(self, other: "Ace") -> bool:
        """Vrai si tout paquet qui correspond à ``other`` correspond aussi à ``self``."""
        if not (self.ok and other.ok):
            return False
        if self.protocol is not None and self.protocol != other.protocol:
            return False
        if not (self.src.covers(other.src) and self.dst.covers(other.dst)):
            return False
        for mine, theirs in ((self.src_ports, other.src_ports), (self.dst_ports, other.dst_ports)):
            if mine is not None and (theirs is None or not mine.covers(theirs)):
                return False
        return self.extras <= other.extras

    def match(
        self,
        src: int,
        dst: Optional[int] = None,
        proto: Optional[int] = None,
        sport: Optional[int] = None,
        dport: Optional[int] = None,
    ) -> str:
        """« yes », « no » ou « maybe » (quand une info du paquet est inconnue)."""
        if not self.ok:
            return "maybe"
        if not self.src.matches(src):
            return "no"
        maybe = False
        if not self.dst.is_any:
            if dst is None:
                maybe = True
            elif not self.dst.matches(dst):
                return "no"
        if self.protocol is not None:
            if proto is None:
                maybe = True
            elif proto != self.protocol:
                return "no"
        for ports, value in ((self.src_ports, sport), (self.dst_ports, dport)):
            if ports is None:
                continue
            if value is None:
                maybe = True
            elif not ports.contains(value):
                return "no"
        if self.extras:
            maybe = True
        return "maybe" if maybe else "yes"


def _parse_protocol(token: str) -> Optional[int]:
    if token.isdigit():
        return int(token)
    return PROTOCOLS[token.lower()]


def _parse_address(tokens: Sequence[str], index: int, standard: bool = False) -> Tuple[AddrSpec, int]:
    token = tokens[index]
    if token == "any":
        return ANY, index + 1
    if token == "host":
        addr = ip_to_int(tokens[index + 1])
        if addr is None:
            raise ValueError(tokens[index + 1])
        return AddrSpec(addr, 0), index + 2
    if "/" in token:
        net = ip_network(token, strict=False)
        return AddrSpec(int(net.network_address), int(net.hostmask)), index + 1
    addr = ip_to_int(token)
    if addr is None:
        raise ValueError(token)
    if index + 1 < len(tokens):
        wildcard = ip_to_int(tokens[index + 1])
        if wildcard is not None:
            return AddrSpec(addr, wildcard), index + 2
    if standard:
        return AddrSpec(addr, 0), index + 1
    raise ValueError(token)


def _parse_ports(
    tokens: Sequence[str], index: int, protocol: Optional[int]
) -> Tuple[Optional[PortSet], int]:
    if index >= len(tokens) or tokens[index] not in _PORT_OPERATORS:
        return None, index
    operator = tokens[index]
    names = UDP_PORTS if protocol == UDP else TCP_PORTS

    def port(token: str) -> int:
        return int(token) if token.isdigit() else names[token]

    if operator == "range":
        low, high = port(tokens[index + 1]), port(tokens[index + 2])
        return PortSet(((low, high),)), index + 3
    value = port(tokens[index + 1])
    index += 2
    if operator == "eq":
        values = [value]
        while index < len(tokens) and (tokens[index].isdigit() or tokens[index] in names):
            values.append(port(tokens[index]))
            index += 1
        return PortSet(tuple((v, v) for v in values)), index
    if operator == "neq":
        ranges = tuple(r for r in ((0, value - 1), (value + 1, 65535)) if r[0] <= r[1])
        return PortSet(ranges), index
    if operator == "lt":
        return PortSet(((0, value - 1),)), index
    return PortSet(((value + 1, 65535),)), index


def parse_ace(text: str, kind: str, position: int, display: Optional[str] = None) -> Ace:
    """Lit « permit tcp 10.0.0.0 0.0.0.255 any eq www »."""
    tokens = text.split()
    ace = Ace(position=position, action=tokens[0], text=display or text)
    try:
        index = 1
        if kind == "standard":
            ace.src, index = _parse_address(tokens, index, standard=True)
        else:
            ace.protocol = _parse_protocol(tokens[index])
            index += 1
            ace.src, index = _parse_address(tokens, index)
            ace.src_ports, index = _parse_ports(tokens, index, ace.protocol)
            ace.dst, index = _parse_address(tokens, index)
            ace.dst_ports, index = _parse_ports(tokens, index, ace.protocol)
        ace.extras = frozenset(t for t in tokens[index:] if t not in _IGNORED_EXTRAS)
    except (IndexError, ValueError, KeyError):
        ace.ok = False
    return ace


@dataclass
class Acl:
    """Une ACL (numérotée ou nommée) et ses lignes, dans l'ordre."""

    name: str
    kind: str  # "standard" ou "extended"
    numbered: bool = False
    entries: List[Ace] = field(default_factory=list)

    def add(self, entry: str, display: Optional[str] = None) -> Ace:
        ace = parse_ace(entry, self.kind, len(self.entries) + 1, display)
        self.entries.append(ace)
        return ace

    @property
    def has_permit(self) -> bool:
        return any(ace.action == "permit" for ace in self.entries)

    def may_permit(
        self,
        src: int,
        dst: Optional[int] = None,
        proto: Optional[int] = None,
        sport: Optional[int] = None,
        dport: Optional[int] = None,
    ) -> bool:
        """Vrai si au moins une partie de ce trafic peut être autorisée.

        On simule l'ACL ligne par ligne (la première ligne qui correspond gagne,
        puis deny implicite). Dans le doute, on répond « oui » pour éviter les
        fausses alertes.
        """
        for ace in self.entries:
            result = ace.match(src, dst, proto, sport, dport)
            if result == "no":
                continue
            if ace.action == "permit":
                return True
            if result == "yes":
                return False
        return False
