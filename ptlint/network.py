"""Vue d'ensemble : tous les équipements analysés et les liens entre eux."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path
from typing import Dict, FrozenSet, Iterator, List, Optional, Sequence, Set, Tuple

from . import ios
from .model import Device, Interface

#: (nom de l'équipement, nom complet de l'interface)
Endpoint = Tuple[str, str]


@dataclass(frozen=True)
class Link:
    """Un câble entre deux équipements analysés (vu par CDP)."""

    a: Endpoint
    b: Endpoint

    @property
    def key(self) -> FrozenSet[Endpoint]:
        return frozenset((self.a, self.b))


@dataclass(frozen=True)
class ExternalLink:
    """Un voisin CDP qui ne fait pas partie des fichiers analysés (FAI, PC…)."""

    device: str
    interface: str
    neighbor: str
    neighbor_port: str
    platform: str = ""


Adjacency = Tuple[Tuple[Device, Interface], Tuple[Device, Interface], IPv4Network]


class Network:
    def __init__(self, devices: Sequence[Device]):
        self.devices: List[Device] = sorted(devices, key=lambda d: ios.natural_key(d.hostname))
        self.notes: List[str] = []
        self.duplicate_hostnames: Dict[str, List[Device]] = {}
        self._assign_names()
        self._by_hostname: Dict[str, Optional[Device]] = {}
        for dev in self.devices:
            key = dev.hostname.lower()
            self._by_hostname[key] = None if key in self._by_hostname else dev
        self.addresses: List[Tuple[Device, Interface, IPv4Interface]] = [
            (dev, itf, addr)
            for dev in self.devices
            for itf in dev.interfaces.values()
            for addr in itf.addresses
        ]
        self.virtual: List[Tuple[Device, Interface, IPv4Address]] = [
            (dev, itf, vip)
            for dev in self.devices
            for itf in dev.interfaces.values()
            for vip in itf.virtual_ips
        ]
        self.links, self.external_links = self._build_links()
        if len(self.devices) > 1 and not any(dev.cdp for dev in self.devices):
            self.notes.append(
                "Aucune sortie « show cdp neighbors » trouvée : les vérifications des liens "
                "entre équipements (trunks, VLAN natif, EtherChannel…) n'ont pas été faites."
            )

    def __iter__(self) -> Iterator[Device]:
        return iter(self.devices)

    def _assign_names(self) -> None:
        groups: Dict[str, List[Device]] = defaultdict(list)
        for dev in self.devices:
            groups[dev.hostname.lower()].append(dev)
        for devices in groups.values():
            if len(devices) > 1:
                self.duplicate_hostnames[devices[0].hostname] = devices
                for dev in devices:
                    dev.name = f"{dev.hostname} ({Path(dev.source).name})"
            else:
                devices[0].name = devices[0].hostname

    # -- recherche -------------------------------------------------------------

    def find_device(self, ident: str) -> Optional[Device]:
        """Retrouve un équipement à partir d'un Device ID CDP (« R1 » ou « R1.lab.local »)."""
        key = ident.strip().lower()
        if key in self._by_hostname:
            return self._by_hostname[key]
        return self._by_hostname.get(key.split(".")[0])

    def device(self, name: str) -> Optional[Device]:
        return next((dev for dev in self.devices if dev.name == name), None)

    def endpoint(self, end: Endpoint) -> Tuple[Optional[Device], Optional[Interface]]:
        dev = self.device(end[0])
        return dev, (dev.interfaces.get(end[1]) if dev else None)

    def owners(self, ip: IPv4Address) -> List[Tuple[Device, Interface]]:
        """Équipements qui possèdent cette IP (adresse réelle ou virtuelle HSRP/VRRP)."""
        real = [(dev, itf) for dev, itf, addr in self.addresses if addr.ip == ip]
        virtual = [(dev, itf) for dev, itf, vip in self.virtual if vip == ip]
        return real + virtual

    def addresses_in(self, network: IPv4Network) -> List[Tuple[Device, Interface, IPv4Interface]]:
        return [entry for entry in self.addresses if entry[2].ip in network]

    def virtual_in(self, network: IPv4Network) -> List[Tuple[Device, Interface, IPv4Address]]:
        return [entry for entry in self.virtual if entry[2] in network]

    def known_networks(self) -> Set[IPv4Network]:
        return {addr.network for _, _, addr in self.addresses}

    # -- liens -------------------------------------------------------------------

    def _build_links(self) -> Tuple[List[Link], List[ExternalLink]]:
        links: List[Link] = []
        external: List[ExternalLink] = []
        seen: Set[FrozenSet[Endpoint]] = set()
        seen_external: Set[Tuple[str, str]] = set()
        for dev in self.devices:
            for entry in dev.cdp:
                neighbor = self.find_device(entry.neighbor)
                if neighbor is None or neighbor is dev:
                    if (dev.name, entry.local_if) not in seen_external:
                        seen_external.add((dev.name, entry.local_if))
                        external.append(
                            ExternalLink(dev.name, entry.local_if, entry.neighbor,
                                         entry.remote_if, entry.platform)
                        )
                    continue
                link = Link((dev.name, entry.local_if), (neighbor.name, entry.remote_if))
                if link.key not in seen:
                    seen.add(link.key)
                    links.append(link)
        linked = {end for link in links for end in (link.a, link.b)}
        external = [ext for ext in external if (ext.device, ext.interface) not in linked]
        return links, external

    def l3_adjacencies(self) -> List[Adjacency]:
        """Paires d'interfaces de routeurs dans le même sous-réseau (liens de niveau 3)."""
        groups: Dict[IPv4Network, List[Tuple[Device, Interface]]] = defaultdict(list)
        for dev in self.devices:
            if not dev.is_l3:
                continue
            for itf in dev.interfaces.values():
                if itf.ip is None or dev.is_down(itf):
                    continue
                groups[itf.ip.network].append((dev, itf))
        pairs: List[Adjacency] = []
        for subnet, members in groups.items():
            for index, first in enumerate(members):
                for second in members[index + 1:]:
                    if first[0] is not second[0]:
                        pairs.append((first, second, subnet))
        return pairs
