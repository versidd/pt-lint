"""NAT / PAT."""
from __future__ import annotations

from .base import check, finding


def _permit_network_fix(acl, network) -> str:
    """Ligne à ajouter à l'ACL du NAT pour autoriser un réseau."""
    source = f"{network.network_address} {network.hostmask}"
    rule = f"permit {source}" if acl.kind == "standard" else f"permit ip {source} any"
    if acl.numbered:
        return f"access-list {acl.name} {rule}"
    return f"ip access-list {acl.kind} {acl.name}\n {rule}"


@check
def nat_rules(net):
    for dev in net:
        if not dev.nat_rules:
            continue
        interfaces = list(dev.interfaces.values())
        inside = [itf for itf in interfaces if itf.nat == "inside"]
        outside = [itf for itf in interfaces if itf.nat == "outside"]
        if not inside:
            yield finding(
                "NAT001",
                "Du NAT est configuré mais aucune interface n'a « ip nat inside » : rien ne sera "
                "traduit.",
                dev,
                where="NAT",
                fix="interface <interface côté LAN>\n ip nat inside",
            )
        if not outside:
            yield finding(
                "NAT002",
                "Du NAT est configuré mais aucune interface n'a « ip nat outside » : rien ne sera "
                "traduit.",
                dev,
                where="NAT",
                fix="interface <interface côté Internet>\n ip nat outside",
            )
        for rule in dev.nat_rules:
            if rule.acl and rule.acl not in dev.acls:
                yield finding(
                    "NAT003",
                    f"« {rule.text} » utilise l'ACL {rule.acl}, qui n'existe pas : aucune adresse "
                    "ne sera traduite.",
                    dev,
                    where="NAT",
                    fix=f"access-list {rule.acl} permit <réseau LAN> <wildcard>",
                )
            if rule.pool and rule.pool not in dev.nat_pools:
                yield finding(
                    "NAT004",
                    f"« {rule.text} » utilise le pool {rule.pool}, qui n'existe pas "
                    "(ip nat pool …).",
                    dev,
                    where="NAT",
                )
            if rule.interface:
                itf = dev.interfaces.get(rule.interface)
                if itf is None:
                    yield finding(
                        "NAT004",
                        f"« {rule.text} » utilise l'interface {rule.interface}, qui n'existe pas "
                        "sur ce routeur.",
                        dev,
                        where="NAT",
                    )
                elif itf.ip is None and not itf.dhcp_client:
                    yield finding(
                        "NAT004",
                        f"« {rule.text} » traduit vers l'adresse de {itf.short}, mais cette "
                        "interface n'a pas d'adresse IP.",
                        dev,
                        where="NAT",
                    )
                elif itf.nat != "outside":
                    yield finding(
                        "NAT007",
                        f"Le PAT utilise l'adresse de {itf.short}, mais cette interface n'est pas "
                        "en « ip nat outside ».",
                        dev,
                        where=itf.short,
                        fix=f"interface {itf.name}\n ip nat outside",
                    )
            acl = dev.acls.get(rule.acl) if rule.acl else None
            if acl is None:
                continue
            for itf in inside:
                if itf.ip is None or itf.ip.network.prefixlen > 29:
                    continue  # /30 et /31 = liens entre routeurs, pas des LAN
                first_host = int(itf.ip.network.network_address) + 1
                if acl.may_permit(src=first_host):
                    continue
                network = itf.ip.network
                yield finding(
                    "NAT005",
                    f"{itf.short} est en « ip nat inside » mais son réseau ({network}) n'est pas "
                    f"autorisé par l'ACL {acl.name} du NAT : ces PC ne sortiront pas sur Internet.",
                    dev,
                    where=itf.short,
                    fix=_permit_network_fix(acl, network),
                )
        if outside and not any(route.prefix.prefixlen == 0 for route in dev.static_routes):
            yield finding(
                "NAT006",
                "Ce routeur fait du NAT vers l'extérieur mais n'a pas de route par défaut "
                "(ip route 0.0.0.0 0.0.0.0 …) : il ne saura pas où envoyer le trafic Internet.",
                dev,
                where="routes",
                fix="ip route 0.0.0.0 0.0.0.0 <IP du FAI>",
            )
