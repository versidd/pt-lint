"""Modèle d'un équipement Cisco, construit à partir de sa running-config."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_network
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from . import ios
from .acl import Acl, kind_from_number

FULL = 0xFFFFFFFF
DEFAULT_HOSTNAMES = frozenset({"router", "switch", "ciscoasa"})
ROUTING_PROTOCOLS = ("ospf", "eigrp", "rip")
PROTOCOL_LABELS = {"ospf": "OSPF", "eigrp": "EIGRP", "rip": "RIP"}
_HASHED_PASSWORD_TYPES = frozenset({"5", "7", "8", "9"})


def to_ip(text: str) -> Optional[IPv4Address]:
    try:
        return IPv4Address(text)
    except ValueError:
        return None


def wildcard_match(ip: IPv4Address, addr: int, wildcard: int) -> bool:
    keep = ~wildcard & FULL
    return (int(ip) & keep) == (addr & keep)


def classful_wildcard(addr: int) -> int:
    """Wildcard de la classe A/B/C d'une adresse (RIP, EIGRP sans wildcard)."""
    first = addr >> 24
    if first < 128:
        return 0x00FFFFFF
    if first < 192:
        return 0x0000FFFF
    return 0x000000FF


def parse_area(text: str) -> Optional[int]:
    if text.isdigit():
        return int(text)
    ip = to_ip(text)
    return int(ip) if ip is not None else None


def _is_cleartext(tokens: List[str], keyword: str = "password") -> bool:
    """« password cisco » ou « password 0 cisco » -> True ; « password 7 0822… » -> False."""
    if keyword not in tokens:
        return False
    index = tokens.index(keyword)
    if index + 1 >= len(tokens):
        return False
    return tokens[index + 1] not in _HASHED_PASSWORD_TYPES


# ---------------------------------------------------------------------------
# Éléments de configuration
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class Interface:
    name: str
    ip: Optional[IPv4Interface] = None
    secondary: List[IPv4Interface] = field(default_factory=list)
    dhcp_client: bool = False
    has_ip_line: bool = False  # « ip address … » ou « no ip address » présent
    shutdown: bool = False
    description: str = ""
    # Niveau 2
    has_switchport_cmd: bool = False
    no_switchport: bool = False
    mode: Optional[str] = None
    access_vlan: Optional[int] = None
    native_vlan: int = 1
    allowed_vlans: Optional[Set[int]] = None  # None = tous les VLAN
    nonegotiate: bool = False
    channel_group: Optional[int] = None
    channel_mode: Optional[str] = None
    # Sous-interfaces (router-on-a-stick)
    dot1q_vlan: Optional[int] = None
    dot1q_native: bool = False
    # Niveau 3
    helpers: List[IPv4Address] = field(default_factory=list)
    nat: Optional[str] = None
    acl_in: Optional[str] = None
    acl_out: Optional[str] = None
    ospf_area: Optional[Tuple[str, int]] = None
    ospf_hello: Optional[int] = None
    ospf_dead: Optional[int] = None
    virtual_ips: List[IPv4Address] = field(default_factory=list)

    @property
    def short(self) -> str:
        return ios.short_ifname(self.name)

    @property
    def addresses(self) -> List[IPv4Interface]:
        return ([self.ip] if self.ip else []) + list(self.secondary)

    @property
    def is_subinterface(self) -> bool:
        return ios.is_subinterface(self.name)

    @property
    def parent(self) -> str:
        return ios.parent_ifname(self.name)

    @property
    def is_physical(self) -> bool:
        return not self.is_subinterface and not ios.is_logical(self.name)

    @property
    def svi_vlan(self) -> Optional[int]:
        if self.name.startswith("Vlan") and self.name[4:].isdigit():
            return int(self.name[4:])
        return None

    @property
    def effective_access_vlan(self) -> int:
        return self.access_vlan or 1

    @property
    def allowed(self) -> Set[int]:
        return set(ios.ALL_VLANS) if self.allowed_vlans is None else set(self.allowed_vlans)

    @property
    def ospf_timers(self) -> Tuple[int, int]:
        hello = self.ospf_hello or 10
        dead = self.ospf_dead or 4 * hello
        return hello, dead


@dataclass
class DhcpPool:
    name: str
    network: Optional[IPv4Network] = None
    default_routers: List[IPv4Address] = field(default_factory=list)
    dns_servers: List[IPv4Address] = field(default_factory=list)


@dataclass
class NatRule:
    text: str
    kind: str  # "dynamic" ou "static"
    acl: Optional[str] = None
    pool: Optional[str] = None
    interface: Optional[str] = None
    overload: bool = False


@dataclass
class StaticRoute:
    text: str
    prefix: IPv4Network
    next_hop: Optional[IPv4Address] = None
    interface: Optional[str] = None


@dataclass
class NetworkStatement:
    addr: int
    wildcard: int
    text: str
    area: Optional[int] = None


@dataclass
class RoutingProcess:
    protocol: str  # "ospf", "eigrp" ou "rip"
    ident: str = ""
    networks: List[NetworkStatement] = field(default_factory=list)
    router_id: Optional[IPv4Address] = None
    passive_default: bool = False
    passive: Set[str] = field(default_factory=set)
    nonpassive: Set[str] = field(default_factory=set)
    version: Optional[int] = None

    @property
    def label(self) -> str:
        if self.protocol == "rip":
            return "RIP"
        return f"{PROTOCOL_LABELS[self.protocol]} {self.ident}".strip()

    def is_passive(self, ifname: str) -> bool:
        if self.passive_default:
            return ifname not in self.nonpassive
        return ifname in self.passive


@dataclass
class Coverage:
    """Une interface prise en compte par un processus de routage."""

    process: RoutingProcess
    passive: bool
    area: Optional[int] = None
    statement: Optional[NetworkStatement] = None


@dataclass
class LineBlock:
    kind: str  # "con", "vty" ou "aux"
    text: str
    login: Optional[str] = None  # "login", "local" ou "aaa"
    password: bool = False
    transport: Optional[List[str]] = None
    access_class: Optional[str] = None


@dataclass
class AclRef:
    """Un endroit de la config qui utilise une ACL."""

    name: str
    kind: str  # "in", "out", "vty", "nat" ou "autre"
    where: str


@dataclass(eq=False)
class Device:
    hostname: str
    source: str = ""
    name: str = ""  # nom affiché, unique (hostname, + fichier si doublon)
    hostname_configured: bool = False
    interfaces: Dict[str, Interface] = field(default_factory=dict)
    dhcp_pools: Dict[str, DhcpPool] = field(default_factory=dict)
    dhcp_excluded: List[Tuple[IPv4Address, IPv4Address]] = field(default_factory=list)
    acls: Dict[str, Acl] = field(default_factory=dict)
    acl_refs: List[AclRef] = field(default_factory=list)
    nat_rules: List[NatRule] = field(default_factory=list)
    nat_pools: Dict[str, Tuple[Optional[IPv4Address], Optional[IPv4Address]]] = field(
        default_factory=dict
    )
    static_routes: List[StaticRoute] = field(default_factory=list)
    default_gateway: Optional[IPv4Address] = None
    ip_routing: Optional[bool] = None
    processes: List[RoutingProcess] = field(default_factory=list)
    lines: List[LineBlock] = field(default_factory=list)
    usernames: List[str] = field(default_factory=list)
    enable_secret: bool = False
    enable_password: bool = False
    service_password_encryption: bool = False
    domain_name: Optional[str] = None
    cleartext: List[str] = field(default_factory=list)
    config_vlans: Dict[int, str] = field(default_factory=dict)
    vlan_db: Optional[Dict[int, str]] = None
    cdp: List[ios.CdpEntry] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.name:
            self.name = self.hostname

    # -- type d'équipement -------------------------------------------------

    @property
    def physical_interfaces(self) -> List[Interface]:
        return [itf for itf in self.interfaces.values() if itf.is_physical]

    @property
    def is_l3(self) -> bool:
        """Vrai si l'équipement route (routeur, ou switch avec « ip routing »)."""
        if self.ip_routing is not None:
            return self.ip_routing
        return any(
            itf.has_ip_line and not itf.no_switchport and not itf.has_switchport_cmd
            for itf in self.physical_interfaces
        )

    @property
    def has_l2_ports(self) -> bool:
        return any(
            itf.has_switchport_cmd or (not itf.has_ip_line and not itf.no_switchport)
            for itf in self.physical_interfaces
        )

    @property
    def kind(self) -> str:
        if self.is_l3:
            return "switch L3" if self.ip_routing and self.has_l2_ports else "routeur"
        if self.has_l2_ports:
            return "switch"
        return "équipement"

    @property
    def looks_valid(self) -> bool:
        return bool(self.hostname_configured or self.interfaces or self.cdp)

    def is_switchport(self, itf: Interface) -> bool:
        if itf.no_switchport or itf.is_subinterface:
            return False
        if itf.has_switchport_cmd:
            return True
        if itf.name.startswith(("Loopback", "Vlan", "Tunnel", "Null", "Serial", "Dialer",
                                "Virtual-Template", "Multilink", "BVI")):
            return False
        return not itf.has_ip_line and self.has_l2_ports

    def is_down(self, itf: Interface) -> bool:
        """Éteinte elle-même, ou sous-interface d'une interface éteinte."""
        if itf.shutdown:
            return True
        if itf.is_subinterface:
            parent = self.interfaces.get(itf.parent)
            return bool(parent and parent.shutdown)
        return False

    # -- adresses ----------------------------------------------------------

    @property
    def all_addresses(self) -> List[IPv4Interface]:
        return [addr for itf in self.interfaces.values() for addr in itf.addresses]

    def is_excluded(self, ip: IPv4Address) -> bool:
        return any(low <= ip <= high for low, high in self.dhcp_excluded)

    # -- routage dynamique ---------------------------------------------------

    def processes_of(self, protocol: str) -> List[RoutingProcess]:
        return [proc for proc in self.processes if proc.protocol == protocol]

    def runs(self, protocol: str) -> bool:
        if self.processes_of(protocol):
            return True
        return protocol == "ospf" and any(itf.ospf_area for itf in self.interfaces.values())

    def coverage(self, itf: Interface, protocol: str) -> List[Coverage]:
        """Processus de routage qui prennent en compte cette interface."""
        if itf.ip is None:
            return []
        if protocol == "ospf":
            if itf.ospf_area is not None:
                pid, area = itf.ospf_area
                proc = next(
                    (p for p in self.processes_of("ospf") if p.ident == pid),
                    RoutingProcess("ospf", pid),
                )
                return [Coverage(proc, proc.is_passive(itf.name), area)]
            for proc in self.processes_of("ospf"):
                for stmt in proc.networks:
                    if wildcard_match(itf.ip.ip, stmt.addr, stmt.wildcard):
                        return [Coverage(proc, proc.is_passive(itf.name), stmt.area, stmt)]
            return []
        return [
            Coverage(proc, proc.is_passive(itf.name))
            for proc in self.processes_of(protocol)
            if any(wildcard_match(itf.ip.ip, s.addr, s.wildcard) for s in proc.networks)
        ]

    def ospf_router_id(self, proc: RoutingProcess) -> Optional[IPv4Address]:
        """router-id, sinon plus haute loopback, sinon plus haute IP active."""
        if proc.router_id:
            return proc.router_id
        loopbacks = [
            itf.ip.ip for itf in self.interfaces.values()
            if itf.name.startswith("Loopback") and itf.ip and not itf.shutdown
        ]
        if loopbacks:
            return max(loopbacks)
        others = [itf.ip.ip for itf in self.interfaces.values() if itf.ip and not self.is_down(itf)]
        return max(others) if others else None


# ---------------------------------------------------------------------------
# Lecture de la configuration
# ---------------------------------------------------------------------------


def _apply_allowed(current: Optional[Set[int]], args: List[str]) -> Optional[Set[int]]:
    """Applique « switchport trunk allowed vlan [add|remove|except] … »."""
    if not args:
        return current
    base = set(ios.ALL_VLANS) if current is None else set(current)
    operation = args[0]
    try:
        if operation == "all":
            return None
        if operation == "none":
            return set()
        if operation == "add" and len(args) > 1:
            return base | ios.parse_vlan_list(args[1])
        if operation == "remove" and len(args) > 1:
            return base - ios.parse_vlan_list(args[1])
        if operation == "except" and len(args) > 1:
            return set(ios.ALL_VLANS) - ios.parse_vlan_list(args[1])
        return ios.parse_vlan_list(operation)
    except ValueError:
        return current


def _parse_interface(name: str, node: ios.Node) -> Interface:
    itf = Interface(name=ios.normalize_ifname(name))
    for child in node.children:
        text = child.text
        words = text.split()
        lower = text.lower()
        if lower.startswith("ip address "):
            itf.has_ip_line = True
            if len(words) >= 3 and words[2] == "dhcp":
                itf.dhcp_client = True
            elif len(words) >= 4:
                try:
                    addr = IPv4Interface(f"{words[2]}/{words[3]}")
                except ValueError:
                    continue
                if "secondary" in words[4:]:
                    itf.secondary.append(addr)
                else:
                    itf.ip = addr
        elif text == "no ip address":
            itf.has_ip_line = True
        elif text == "shutdown":
            itf.shutdown = True
        elif text == "no shutdown":
            itf.shutdown = False
        elif words[0] == "description":
            itf.description = text[len("description"):].strip()
        elif lower.startswith("encapsulation dot1q ") and len(words) >= 3 and words[2].isdigit():
            itf.dot1q_vlan = int(words[2])
            itf.dot1q_native = "native" in words[3:]
        elif text == "no switchport":
            itf.no_switchport = True
        elif words[0] == "switchport":
            itf.has_switchport_cmd = True
            if len(words) >= 3 and words[1] == "mode":
                itf.mode = " ".join(words[2:])
            elif len(words) >= 4 and words[1:3] == ["access", "vlan"] and words[3].isdigit():
                itf.access_vlan = int(words[3])
            elif len(words) >= 5 and words[1:4] == ["trunk", "native", "vlan"] and words[4].isdigit():
                itf.native_vlan = int(words[4])
            elif len(words) >= 5 and words[1:4] == ["trunk", "allowed", "vlan"]:
                itf.allowed_vlans = _apply_allowed(itf.allowed_vlans, words[4:])
            elif words[1:] == ["nonegotiate"]:
                itf.nonegotiate = True
        elif words[0] == "channel-group" and len(words) >= 2 and words[1].isdigit():
            itf.channel_group = int(words[1])
            itf.channel_mode = words[3] if len(words) >= 4 and words[2] == "mode" else "on"
        elif lower.startswith("ip helper-address ") and len(words) >= 3:
            helper = to_ip(words[-1])
            if helper:
                itf.helpers.append(helper)
        elif text in ("ip nat inside", "ip nat outside"):
            itf.nat = words[2]
        elif lower.startswith("ip access-group ") and len(words) >= 3:
            direction = words[3] if len(words) >= 4 else "in"
            if direction == "out":
                itf.acl_out = words[2]
            else:
                itf.acl_in = words[2]
        elif lower.startswith("ip ospf ") and len(words) >= 4:
            if words[2] == "hello-interval" and words[3].isdigit():
                itf.ospf_hello = int(words[3])
            elif words[2] == "dead-interval" and words[3].isdigit():
                itf.ospf_dead = int(words[3])
            elif len(words) >= 5 and words[3] == "area":
                area = parse_area(words[4])
                if area is not None:
                    itf.ospf_area = (words[2], area)
        elif words[0] in ("standby", "vrrp", "glbp") and "ip" in words:
            index = words.index("ip")
            if index + 1 < len(words):
                vip = to_ip(words[index + 1])
                if vip:
                    itf.virtual_ips.append(vip)
    return itf


def _parse_dhcp_pool(name: str, node: ios.Node) -> DhcpPool:
    pool = DhcpPool(name=name)
    for child in node.children:
        words = child.text.split()
        if words[0] == "network" and len(words) >= 3:
            try:
                pool.network = ip_network(f"{words[1]}/{words[2].lstrip('/')}", strict=False)
            except ValueError:
                pass
        elif words[0] == "default-router":
            pool.default_routers = [ip for ip in map(to_ip, words[1:]) if ip]
        elif words[0] == "dns-server":
            pool.dns_servers = [ip for ip in map(to_ip, words[1:]) if ip]
    return pool


def _parse_named_acl(dev: Device, words: List[str], node: ios.Node) -> None:
    if len(words) < 4 or words[2] not in ("standard", "extended"):
        return
    name = words[3]
    acl = dev.acls.setdefault(name, Acl(name=name, kind=words[2]))
    for child in node.children:
        text = re.sub(r"^\d+\s+", "", child.text)  # numéros de séquence éventuels
        text = re.sub(r"\s*\(\d+ match(es)?\)\s*$", "", text)
        if text.split()[0] in ("permit", "deny"):
            acl.add(text)


def _parse_numbered_acl(dev: Device, text: str, words: List[str]) -> None:
    if len(words) < 4:
        return
    kind = kind_from_number(words[1])
    if kind is None or words[2] not in ("permit", "deny"):
        return
    acl = dev.acls.setdefault(words[1], Acl(name=words[1], kind=kind, numbered=True))
    acl.add(" ".join(words[2:]), display=text)


def _parse_nat(dev: Device, text: str, words: List[str]) -> None:
    if len(words) >= 6 and words[2] == "pool":
        dev.nat_pools[words[3]] = (to_ip(words[4]), to_ip(words[5]))
        return
    if words[2:4] != ["inside", "source"] or len(words) < 5:
        return
    rest = words[4:]
    rule = NatRule(text=text, kind="static" if rest[0] == "static" else "dynamic")
    if rule.kind == "dynamic":
        if "list" in rest and rest.index("list") + 1 < len(rest):
            rule.acl = rest[rest.index("list") + 1]
        if "pool" in rest and rest.index("pool") + 1 < len(rest):
            rule.pool = rest[rest.index("pool") + 1]
        if "interface" in rest and rest.index("interface") + 1 < len(rest):
            rule.interface = ios.normalize_ifname(rest[rest.index("interface") + 1])
        rule.overload = "overload" in rest
    dev.nat_rules.append(rule)


def _parse_static_route(dev: Device, text: str, words: List[str]) -> None:
    if len(words) < 5 or words[2] == "vrf":
        return
    try:
        prefix = ip_network(f"{words[2]}/{words[3]}", strict=False)
    except ValueError:
        return
    route = StaticRoute(text=text, prefix=prefix)
    target = words[4]
    route.next_hop = to_ip(target)
    if route.next_hop is None:
        route.interface = ios.normalize_ifname(target)
        if len(words) > 5:
            route.next_hop = to_ip(words[5])
    dev.static_routes.append(route)


def _parse_router(dev: Device, words: List[str], node: ios.Node) -> None:
    protocol = words[1]
    if protocol not in ROUTING_PROTOCOLS or "vrf" in words:
        return
    proc = RoutingProcess(protocol=protocol, ident=words[2] if len(words) > 2 else "")
    for child in node.children:
        text = child.text
        cw = text.split()
        if cw[0] == "network" and len(cw) >= 2:
            addr = to_ip(cw[1])
            if addr is None:
                continue
            wildcard_ip = to_ip(cw[2]) if len(cw) >= 3 else None
            if protocol == "rip":
                wildcard = classful_wildcard(int(addr))
            elif wildcard_ip is not None:
                wildcard = int(wildcard_ip)
            else:
                wildcard = classful_wildcard(int(addr)) if protocol == "eigrp" else 0
            area = None
            if protocol == "ospf" and "area" in cw and cw.index("area") + 1 < len(cw):
                area = parse_area(cw[cw.index("area") + 1])
            proc.networks.append(NetworkStatement(int(addr), wildcard, text, area))
        elif text == "passive-interface default":
            proc.passive_default = True
        elif cw[0] == "passive-interface" and len(cw) >= 2:
            proc.passive.add(ios.normalize_ifname(" ".join(cw[1:])))
        elif cw[:2] == ["no", "passive-interface"] and len(cw) >= 3:
            proc.nonpassive.add(ios.normalize_ifname(" ".join(cw[2:])))
        elif cw[0] == "router-id" or cw[:2] == ["eigrp", "router-id"]:
            proc.router_id = to_ip(cw[-1])
        elif protocol == "rip" and cw[0] == "version" and len(cw) >= 2 and cw[1].isdigit():
            proc.version = int(cw[1])
    dev.processes.append(proc)


def _parse_line(dev: Device, text: str, words: List[str], node: ios.Node) -> None:
    kind = {"console": "con"}.get(words[1], words[1])
    block = LineBlock(kind=kind, text=text)
    for child in node.children:
        ct = child.text
        cw = ct.split()
        if ct == "login":
            block.login = "login"
        elif ct == "login local":
            block.login = "local"
        elif ct.startswith("login authentication"):
            block.login = "aaa"
        elif cw[0] == "password" and len(cw) >= 2:
            block.password = True
            if _is_cleartext(cw):
                dev.cleartext.append(text)
        elif ct.startswith("transport input") and len(cw) >= 3:
            block.transport = cw[2:]
        elif cw[0] == "access-class" and len(cw) >= 2:
            if len(cw) < 3 or cw[2] == "in":
                block.access_class = cw[1]
    dev.lines.append(block)


_OTHER_ACL_REFS = [
    re.compile(r"^match ip address (?!prefix-list)(.+)$"),
    re.compile(r"^match access-group (?:name )?(\S+)"),
    re.compile(r"^match address (\S+)"),
    re.compile(r"distribute-list (?!prefix )(\S+)"),
    re.compile(r"^snmp-server community \S+ (?:view \S+ )?(?:RO|RW|ro|rw) (\S+)"),
    re.compile(r"^ip http access-class (\S+)"),
    re.compile(r"^ntp access-group \S+ (\S+)"),
]


def _collect_acl_refs(dev: Device, root: ios.Node) -> None:
    for itf in dev.interfaces.values():
        if itf.acl_in:
            dev.acl_refs.append(AclRef(itf.acl_in, "in", itf.short))
        if itf.acl_out:
            dev.acl_refs.append(AclRef(itf.acl_out, "out", itf.short))
    for block in dev.lines:
        if block.access_class:
            dev.acl_refs.append(AclRef(block.access_class, "vty", block.text))
    for rule in dev.nat_rules:
        if rule.acl:
            dev.acl_refs.append(AclRef(rule.acl, "nat", rule.text))
    for node in root.walk():
        for pattern in _OTHER_ACL_REFS:
            match = pattern.search(node.text)
            if match:
                for name in match.group(1).split():
                    dev.acl_refs.append(AclRef(name, "autre", node.text))


def _parse_global(dev: Device, node: ios.Node) -> None:
    text = node.text
    words = text.split()
    first = words[0]
    lower = text.lower()
    if first == "hostname" and len(words) >= 2:
        dev.hostname = words[1]
        dev.hostname_configured = True
    elif first == "interface" and len(words) >= 2:
        itf = _parse_interface(" ".join(words[1:]), node)
        dev.interfaces[itf.name] = itf
    elif lower.startswith("ip dhcp pool ") and len(words) >= 4:
        dev.dhcp_pools[words[3]] = _parse_dhcp_pool(words[3], node)
    elif lower.startswith("ip dhcp excluded-address ") and len(words) >= 4:
        low = to_ip(words[3])
        high = to_ip(words[4]) if len(words) >= 5 else low
        if low and high:
            dev.dhcp_excluded.append((low, high))
    elif lower.startswith("ip access-list "):
        _parse_named_acl(dev, words, node)
    elif first == "access-list":
        _parse_numbered_acl(dev, text, words)
    elif lower.startswith("ip nat ") and len(words) >= 4:
        _parse_nat(dev, text, words)
    elif lower.startswith("ip route "):
        _parse_static_route(dev, text, words)
    elif lower.startswith("ip default-gateway ") and len(words) >= 3:
        dev.default_gateway = to_ip(words[2])
    elif text == "ip routing":
        dev.ip_routing = True
    elif text == "no ip routing":
        dev.ip_routing = False
    elif lower.startswith(("ip domain-name ", "ip domain name ")):
        dev.domain_name = words[-1]
    elif first == "router" and len(words) >= 2:
        _parse_router(dev, words, node)
    elif first == "line" and len(words) >= 2:
        _parse_line(dev, text, words, node)
    elif first == "username" and len(words) >= 2:
        dev.usernames.append(words[1])
        if _is_cleartext(words):
            dev.cleartext.append(f"username {words[1]}")
    elif lower.startswith("enable secret"):
        dev.enable_secret = True
    elif lower.startswith("enable password"):
        dev.enable_password = True
        if _is_cleartext(words):
            dev.cleartext.append("enable password")
    elif text == "service password-encryption":
        dev.service_password_encryption = True
    elif first == "vlan" and len(words) >= 2 and words[1][:1].isdigit():
        name = ""
        for child in node.children:
            if child.text.startswith("name "):
                name = child.text[5:].strip()
        try:
            for vlan in ios.parse_vlan_list(words[1]):
                dev.config_vlans[vlan] = name
        except ValueError:
            pass


def parse_device(text: str, source: str = "") -> Device:
    """Construit un :class:`Device` à partir du contenu d'un fichier."""
    sections = ios.split_sections(text)
    root = ios.build_tree(sections.config)
    dev = Device(hostname=Path(source).stem if source else "?", source=source)
    for node in root.children:
        _parse_global(dev, node)
    dev.name = dev.hostname
    _collect_acl_refs(dev, root)
    dev.cdp = ios.parse_cdp(sections.cdp)
    dev.vlan_db = ios.parse_vlan_brief(sections.vlan) or None
    return dev
