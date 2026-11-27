"""Adressage IP : doublons et masques incohérents."""
from __future__ import annotations

from collections import defaultdict

from .base import check, finding


@check
def duplicate_addresses(net):
    owners = defaultdict(list)
    for dev, itf, addr in net.addresses:
        owners[addr.ip].append((dev, itf))
    for ip, items in owners.items():
        if len(items) < 2:
            continue
        listing = ", ".join(f"{dev.name} {itf.short}" for dev, itf in items)
        yield finding(
            "IP001",
            f"L'adresse {ip} est configurée plusieurs fois ({listing}) : deux interfaces ne "
            "peuvent pas avoir la même IP, ça crée un conflit.",
            *[dev for dev, _ in items],
            where=str(ip),
            scope="global",
        )


@check
def overlapping_networks(net):
    entries = net.addresses
    seen = set()
    for index, (dev1, itf1, addr1) in enumerate(entries):
        for dev2, itf2, addr2 in entries[index + 1:]:
            if dev1 is dev2 or addr1.network == addr2.network:
                continue
            if not addr1.network.overlaps(addr2.network):
                continue
            key = frozenset({(dev1.name, itf1.name), (dev2.name, itf2.name)})
            if key in seen:
                continue
            seen.add(key)
            yield finding(
                "IP002",
                f"{dev1.name} {itf1.short} ({addr1.with_prefixlen}) et {dev2.name} {itf2.short} "
                f"({addr2.with_prefixlen}) sont dans des réseaux qui se chevauchent sans être "
                f"identiques ({addr1.network} et {addr2.network}) : un des deux masques est "
                "sûrement faux.",
                dev1,
                dev2,
                where=f"{addr1.network} / {addr2.network}",
                scope="global",
            )
