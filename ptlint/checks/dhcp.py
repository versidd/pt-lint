"""Serveur DHCP Cisco (ip dhcp pool) et relais (ip helper-address)."""
from __future__ import annotations

from .base import check, finding


def _server_address(net, server, gateway_device):
    """IP du serveur DHCP à mettre dans « ip helper-address » côté passerelle."""
    shared = {addr.network for addr in gateway_device.all_addresses}
    for itf in server.interfaces.values():
        for addr in itf.addresses:
            if addr.network in shared and not server.is_down(itf):
                return str(addr.ip)
    for itf in server.interfaces.values():
        if itf.name.startswith("Loopback") and itf.ip:
            return str(itf.ip.ip)
    for itf in server.interfaces.values():
        if itf.ip and not server.is_down(itf):
            return str(itf.ip.ip)
    return "<IP du serveur DHCP>"


@check
def dhcp_pools(net):
    for server in net:
        for pool in server.dhcp_pools.values():
            network = pool.network
            if network is None:
                continue
            where = f"pool {pool.name}"
            in_network = net.addresses_in(network)
            gateways = [(dev, itf, addr) for dev, itf, addr in in_network if dev.is_l3]
            gateway_hint = str(gateways[0][2].ip) if gateways else "<IP de la passerelle>"

            # -- default-router ------------------------------------------------------
            if not pool.default_routers:
                yield finding(
                    "DHCP002",
                    f"Le pool {pool.name} ({network}) ne donne pas de passerelle (pas de "
                    "« default-router ») : les PC ne pourront pas sortir de leur réseau.",
                    server,
                    where=where,
                    fix=f"ip dhcp pool {pool.name}\n default-router {gateway_hint}",
                )
            for router in pool.default_routers:
                if router not in network:
                    yield finding(
                        "DHCP001",
                        f"Pool {pool.name} : le default-router {router} n'est pas dans le réseau "
                        f"du pool ({network}). Les PC recevront une passerelle injoignable.",
                        server,
                        where=where,
                        fix=f"ip dhcp pool {pool.name}\n default-router {gateway_hint}",
                    )
                    continue
                owners = net.owners(router)
                if not owners and gateways:
                    listing = ", ".join(f"{a.ip} ({d.name} {i.short})" for d, i, a in gateways[:3])
                    yield finding(
                        "DHCP003",
                        f"Pool {pool.name} : aucun équipement n'a l'adresse {router} donnée comme "
                        f"default-router. La passerelle de {network} est {listing}.",
                        server,
                        where=where,
                        fix=f"ip dhcp pool {pool.name}\n default-router {gateway_hint}",
                    )
                elif owners and not any(dev.is_l3 for dev, _ in owners):
                    dev, itf = owners[0]
                    svi_switch = dev.has_l2_ports and itf.svi_vlan is not None
                    yield finding(
                        "DHCP003",
                        f"Pool {pool.name} : le default-router {router} est l'IP de {dev.name} "
                        f"{itf.short}, qui ne route pas (pas de « ip routing ») : il ne peut pas "
                        "servir de passerelle"
                        + (" tant que le routage n'est pas activé sur ce switch." if svi_switch else "."),
                        server,
                        where=where,
                        fix=(
                            f"! sur {dev.name}\nip routing" if svi_switch
                            else f"ip dhcp pool {pool.name}\n default-router {gateway_hint}"
                        ),
                    )

            if not pool.dns_servers:
                yield finding(
                    "DHCP008",
                    f"Le pool {pool.name} ne donne pas de serveur DNS (pas de « dns-server ») : "
                    "les PC n'arriveront pas à utiliser les noms (www…).",
                    server,
                    where=where,
                    fix=f"ip dhcp pool {pool.name}\n dns-server <IP du serveur DNS>",
                )

            if not in_network:
                yield finding(
                    "DHCP006",
                    f"Pool {pool.name} : aucun des équipements analysés n'a d'interface dans "
                    f"{network}. Ce pool ne servira à personne (ou son « network » est faux).",
                    server,
                    where=where,
                )
                continue

            # -- masque du pool / masque des passerelles ---------------------------------
            for dev, itf, addr in gateways:
                if addr.network != network:
                    yield finding(
                        "DHCP007",
                        f"Pool {pool.name} : le pool est en {network} mais l'interface {itf.short} "
                        f"de {dev.name} est en {addr.with_prefixlen}. Les PC recevront un masque "
                        "qui ne correspond pas à leur réseau.",
                        server,
                        dev,
                        where=where,
                        scope="device",
                    )

            # -- adresses fixes à exclure ---------------------------------------------------
            fixed = {}
            for dev, itf, addr in in_network:
                fixed.setdefault(addr.ip, f"{dev.name} {itf.short}")
            for dev, itf, vip in net.virtual_in(network):
                fixed.setdefault(vip, f"{dev.name} {itf.short}, IP virtuelle")
            missing = [
                (ip, who)
                for ip, who in sorted(fixed.items())
                if ip not in (network.network_address, network.broadcast_address)
                and not server.is_excluded(ip)
            ]
            if missing:
                listing = ", ".join(f"{ip} ({who})" for ip, who in missing)
                plural = len(missing) > 1
                yield finding(
                    "DHCP004",
                    f"Pool {pool.name} : {listing} {'sont' if plural else 'est'} dans la plage "
                    f"distribuée mais pas {'exclues' if plural else 'exclue'}. Le DHCP risque de "
                    f"{'les donner' if plural else 'la donner'} à un PC, d'où un conflit d'IP.",
                    server,
                    where=where,
                    fix="\n".join(f"ip dhcp excluded-address {ip}" for ip, _ in missing),
                )

            # -- relais DHCP ------------------------------------------------------------
            if any(dev is server for dev, _, _ in in_network):
                continue  # le serveur est directement dans le réseau : pas besoin de relais
            for dev, itf, addr in gateways:
                if any(p.network and addr.ip in p.network for p in dev.dhcp_pools.values()):
                    continue
                if itf.helpers:
                    continue
                yield finding(
                    "DHCP005",
                    f"{itf.short} ({addr.ip}) est la passerelle de {addr.network}, dont le pool "
                    f"DHCP « {pool.name} » est sur {server.name}, mais elle n'a pas de "
                    "« ip helper-address » : les demandes DHCP (broadcast) ne sortent pas du "
                    "réseau, les PC n'auront pas d'adresse.",
                    dev,
                    server,
                    where=itf.short,
                    fix=f"interface {itf.name}\n ip helper-address {_server_address(net, server, dev)}",
                    scope="device",
                )


@check
def dhcp_relays(net):
    known = net.known_networks()
    for dev in net:
        for itf in dev.interfaces.values():
            for helper in itf.helpers:
                if any(helper in network for network in known):
                    continue
                yield finding(
                    "DHCP009",
                    f"{itf.short} : « ip helper-address {helper} » vise une adresse qui n'est dans "
                    "aucun réseau des équipements analysés. Faute de frappe ?",
                    dev,
                    where=itf.short,
                )
