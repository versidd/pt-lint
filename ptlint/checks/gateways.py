"""Passerelles des switches (ip default-gateway) et routes statiques."""
from __future__ import annotations

from typing import Callable

from .base import check, finding


def check_next_hop(net, dev, next_hop, connected, rule: str, context: str,
                   fix: Callable[[str], str]):
    """Vérifie qu'une passerelle / un next-hop existe vraiment sur le réseau connecté.

    On ne dit rien si l'autre côté du lien n'a pas été analysé (FAI, serveur…).
    """
    if any(next_hop == addr.ip for addr in dev.all_addresses):
        return
    owners = [(other, itf) for other, itf in net.owners(next_hop) if other is not dev]
    if owners:
        if not any(other.is_l3 for other, _ in owners):
            other, itf = owners[0]
            svi_switch = other.has_l2_ports and itf.svi_vlan is not None
            yield finding(
                rule,
                f"{context} : {next_hop} est l'adresse de {other.name} {itf.short}, qui ne route "
                "pas (pas de « ip routing ») : il ne fera pas suivre les paquets.",
                dev,
                where=str(next_hop),
                fix=f"! sur {other.name}\nip routing" if svi_switch else "",
            )
        return
    candidates = [
        (other, itf, addr)
        for other, itf, addr in net.addresses_in(connected)
        if other is not dev and other.is_l3
    ]
    if not candidates:
        return
    hint = " ou ".join(f"{addr.ip} ({other.name} {itf.short})" for other, itf, addr in candidates[:3])
    yield finding(
        rule,
        f"{context} : aucun équipement n'a l'adresse {next_hop} sur le réseau {connected}. "
        f"Le routeur de ce réseau est {hint} : faute de frappe ?",
        dev,
        where=str(next_hop),
        fix=fix(str(candidates[0][2].ip)),
    )


@check
def switch_gateways(net):
    for dev in net:
        if dev.is_l3 or not dev.has_l2_ports:
            continue
        management = [(itf, addr) for itf in dev.interfaces.values() for addr in itf.addresses]
        if not management:
            continue
        gateway = dev.default_gateway
        if gateway is None:
            itf, addr = management[0]
            routers = [a.ip for other, _, a in net.addresses_in(addr.network) if other.is_l3]
            yield finding(
                "GW003",
                f"{dev.name} a une IP de gestion ({addr.ip} sur {itf.short}) mais pas de "
                "« ip default-gateway » : on ne pourra pas le joindre (ping, SSH) depuis un autre "
                "réseau.",
                dev,
                where="ip default-gateway",
                fix=f"ip default-gateway {routers[0] if routers else '<IP du routeur>'}",
            )
            continue
        networks = [addr.network for _, addr in management if gateway in addr.network]
        if not networks:
            listing = ", ".join(f"{addr.with_prefixlen} sur {itf.short}" for itf, addr in management)
            yield finding(
                "GW001",
                f"ip default-gateway {gateway} n'est dans aucun réseau du switch (IP de gestion : "
                f"{listing}) : il ne pourra jamais joindre sa passerelle.",
                dev,
                where="ip default-gateway",
            )
            continue
        yield from check_next_hop(
            net, dev, gateway, networks[0], "GW002", f"ip default-gateway {gateway}",
            lambda ip: f"ip default-gateway {ip}",
        )


@check
def static_routes(net):
    for dev in net:
        connected = dev.all_addresses
        for route in dev.static_routes:
            next_hop = route.next_hop
            if next_hop is None:
                continue
            networks = [addr.network for addr in connected if next_hop in addr.network]
            if not networks:
                if route.interface:
                    continue
                yield finding(
                    "RT001",
                    f"« {route.text} » : le next-hop {next_hop} n'est dans aucun réseau "
                    f"directement connecté à {dev.name}. Le next-hop doit être l'IP du routeur "
                    "voisin, sur un lien direct.",
                    dev,
                    where=str(route.prefix),
                )
                continue
            prefix = route.prefix
            yield from check_next_hop(
                net, dev, next_hop, networks[0], "RT002", f"« {route.text} »",
                lambda ip, p=prefix: f"ip route {p.network_address} {p.netmask} {ip}",
            )
