"""Routage dynamique : OSPF, EIGRP, RIP."""
from __future__ import annotations

import re
from collections import defaultdict
from ipaddress import IPv4Address

from ..model import FULL, PROTOCOL_LABELS, ROUTING_PROTOCOLS, classful_wildcard, wildcard_match
from .acls import wildcard_findings
from .base import check, finding


def network_fix(proc, itf) -> str:
    """Commande à ajouter pour annoncer le réseau d'une interface."""
    network = itf.ip.network
    wildcard = IPv4Address(int(network.hostmask))
    if proc.protocol == "ospf":
        area = next((s.area for s in proc.networks if s.area is not None), 0)
        return f"router ospf {proc.ident}\n network {network.network_address} {wildcard} area {area}"
    if proc.protocol == "eigrp":
        return f"router eigrp {proc.ident}\n network {network.network_address} {wildcard}"
    base = int(network.network_address)
    classful = IPv4Address(base & ~classful_wildcard(base) & FULL)
    return f"router rip\n network {classful}"


def _area_fix(dev, itf, coverage, target) -> str:
    """Commandes pour passer le côté fautif dans la bonne area."""
    pid = coverage.process.ident
    if coverage.statement is None:
        return f"! sur {dev.name}\ninterface {itf.name}\n ip ospf {pid} area {target}"
    old = coverage.statement.text
    new = re.sub(r"area\s+\S+", f"area {target}", old)
    return f"! sur {dev.name}\nrouter ospf {pid}\n no {old}\n {new}"


@check
def routing_statements(net):
    for dev in net:
        for proc in dev.processes:
            for stmt in proc.networks:
                if proc.protocol in ("ospf", "eigrp"):
                    found = list(wildcard_findings(dev, stmt.wildcard, proc.label, stmt.text))
                    yield from found
                    if any(f.rule == "WC001" for f in found):
                        continue  # déjà signalé, inutile d'en rajouter
                if not any(wildcard_match(a.ip, stmt.addr, stmt.wildcard) for a in dev.all_addresses):
                    yield finding(
                        "IGP001",
                        f"{proc.label} : « {stmt.text} » ne correspond à aucune interface de "
                        f"{dev.name}, cette ligne ne sert à rien (adresse ou wildcard faux ?).",
                        dev,
                        where=proc.label,
                    )
            if proc.protocol == "rip" and proc.version != 2:
                yield finding(
                    "RIP001",
                    "RIP tourne en version 1 (pas de « version 2 ») : les mises à jour ne "
                    "contiennent pas de masque, donc pas de VLSM ni de sous-réseaux discontinus.",
                    dev,
                    where="RIP",
                    fix="router rip\n version 2\n no auto-summary",
                )


@check
def routing_adjacencies(net):
    flagged = set()
    for (dev1, itf1), (dev2, itf2), subnet in net.l3_adjacencies():
        link = frozenset({(dev1.name, itf1.name), (dev2.name, itf2.name)})
        label = f"{dev1.name} {itf1.short} ↔ {dev2.name} {itf2.short} ({subnet})"
        for protocol in ROUTING_PROTOCOLS:
            if not (dev1.runs(protocol) and dev2.runs(protocol)):
                continue
            name = PROTOCOL_LABELS[protocol]
            cov1, cov2 = dev1.coverage(itf1, protocol), dev2.coverage(itf2, protocol)
            if not cov1 and not cov2:
                flagged.update({(dev1.name, itf1.name), (dev2.name, itf2.name)})
                fixes = [
                    f"! sur {dev.name}\n{network_fix(dev.processes_of(protocol)[0], itf)}"
                    for dev, itf in ((dev1, itf1), (dev2, itf2))
                    if dev.processes_of(protocol)
                ]
                yield finding(
                    "IGP003",
                    f"{label} : les deux routeurs font du {name} mais aucun n'annonce ce lien, "
                    "ils ne deviendront pas voisins par ici.",
                    dev1,
                    dev2,
                    where=str(subnet),
                    fix="\n".join(fixes),
                    link=link,
                )
                continue
            if not cov1 or not cov2:
                (missing_dev, missing_itf), other = (
                    ((dev1, itf1), dev2) if not cov1 else ((dev2, itf2), dev1)
                )
                flagged.add((missing_dev.name, missing_itf.name))
                procs = missing_dev.processes_of(protocol)
                yield finding(
                    "IGP003",
                    f"{label} : {other.name} annonce ce lien dans {name} mais pas "
                    f"{missing_dev.name}, donc pas de voisinage entre eux.",
                    dev1,
                    dev2,
                    where=str(subnet),
                    fix=f"! sur {missing_dev.name}\n{network_fix(procs[0], missing_itf)}" if procs else "",
                    link=link,
                )
                continue
            if protocol == "eigrp":
                as1 = {c.process.ident for c in cov1}
                as2 = {c.process.ident for c in cov2}
                if not as1 & as2:
                    yield finding(
                        "EIGRP001",
                        f"{label} : EIGRP AS {', '.join(sorted(as1))} côté {dev1.name} et AS "
                        f"{', '.join(sorted(as2))} côté {dev2.name}. Il faut le même numéro d'AS "
                        "des deux côtés pour devenir voisins.",
                        dev1,
                        dev2,
                        where=str(subnet),
                        link=link,
                    )
                    continue
                cov1 = [c for c in cov1 if c.process.ident in as2]
                cov2 = [c for c in cov2 if c.process.ident in as1]
            first1, first2 = cov1[0], cov2[0]
            if protocol == "ospf":
                if first1.area != first2.area:
                    # on corrige le côté qui n'est pas en area 0 (sinon le 2e)
                    if first2.area == 0 and first1.area != 0:
                        fix_dev, fix_itf, fix_cov, target = dev1, itf1, first1, first2.area
                    else:
                        fix_dev, fix_itf, fix_cov, target = dev2, itf2, first2, first1.area
                    yield finding(
                        "OSPF001",
                        f"{label} : {dev1.name} met ce lien dans l'area {first1.area} et "
                        f"{dev2.name} dans l'area {first2.area}. Les deux côtés d'un lien OSPF "
                        "doivent être dans la même area, sinon pas de voisinage.",
                        dev1,
                        dev2,
                        where=str(subnet),
                        fix=_area_fix(fix_dev, fix_itf, fix_cov, target),
                        link=link,
                    )
                    continue
                timers1, timers2 = itf1.ospf_timers, itf2.ospf_timers
                if timers1 != timers2:
                    # on remet le côté « personnalisé » comme l'autre
                    if timers1 != (10, 40):
                        fix_dev, fix_itf, (hello, dead) = dev1, itf1, timers2
                    else:
                        fix_dev, fix_itf, (hello, dead) = dev2, itf2, timers1
                    yield finding(
                        "OSPF002",
                        f"{label} : timers OSPF différents (hello {timers1[0]}/dead {timers1[1]} "
                        f"côté {dev1.name}, hello {timers2[0]}/dead {timers2[1]} côté "
                        f"{dev2.name}) : les routeurs ne deviendront pas voisins.",
                        dev1,
                        dev2,
                        where=str(subnet),
                        fix=(
                            f"! sur {fix_dev.name}\ninterface {fix_itf.name}\n"
                            f" ip ospf hello-interval {hello}\n ip ospf dead-interval {dead}"
                        ),
                        link=link,
                    )
            if protocol == "rip":
                version1 = first1.process.version or 1
                version2 = first2.process.version or 1
                if version1 != version2:
                    yield finding(
                        "RIP002",
                        f"{label} : RIP version {version1} côté {dev1.name} et version "
                        f"{version2} côté {dev2.name} : les mises à jour ne seront pas toutes "
                        "acceptées.",
                        dev1,
                        dev2,
                        where=str(subnet),
                        fix=f"! sur {dev1.name if version1 == 1 else dev2.name}\nrouter rip\n version 2",
                        link=link,
                    )
            passive = [(d, i, c) for d, i, c in ((dev1, itf1, first1), (dev2, itf2, first2)) if c.passive]
            if passive:
                flagged.update((d.name, i.name) for d, i, _ in passive)
                names = " et ".join(f"{d.name} {i.short}" for d, i, _ in passive)
                d, i, c = passive[0]
                proc_cmd = "router rip" if protocol == "rip" else f"router {protocol} {c.process.ident}"
                yield finding(
                    "IGP003",
                    f"{label} : {names} {'sont' if len(passive) > 1 else 'est'} en "
                    f"passive-interface, aucun hello n'est envoyé, donc pas de voisinage {name} "
                    "sur ce lien.",
                    dev1,
                    dev2,
                    where=str(subnet),
                    fix=f"! sur {d.name}\n{proc_cmd}\n no passive-interface {i.name}",
                    link=link,
                )

    for dev in net:
        protocols = [p for p in ROUTING_PROTOCOLS if dev.runs(p)]
        if not protocols or not dev.is_l3:
            continue
        for itf in dev.interfaces.values():
            if itf.ip is None or dev.is_down(itf) or itf.nat == "outside":
                continue
            if (dev.name, itf.name) in flagged:
                continue
            if any(dev.coverage(itf, p) for p in protocols):
                continue
            labels = ", ".join(PROTOCOL_LABELS[p] for p in protocols)
            procs = dev.processes_of(protocols[0])
            yield finding(
                "IGP002",
                f"{itf.short} ({itf.ip.with_prefixlen}) n'est annoncée par aucun protocole de "
                f"routage ({labels}) : les autres routeurs ne connaîtront pas le réseau "
                f"{itf.ip.network}.",
                dev,
                where=itf.short,
                fix=network_fix(procs[0], itf) if procs else "",
            )


@check
def ospf_router_ids(net):
    owners = defaultdict(set)
    for dev in net:
        for proc in dev.processes_of("ospf"):
            router_id = dev.ospf_router_id(proc)
            if router_id is not None:
                owners[router_id].add(dev)
    for router_id, devices in owners.items():
        if len(devices) < 2:
            continue
        names = ", ".join(sorted(dev.name for dev in devices))
        yield finding(
            "OSPF003",
            f"Le router-ID OSPF {router_id} est utilisé par plusieurs routeurs ({names}). Chaque "
            "routeur OSPF doit avoir un router-ID unique (calculé : router-id, sinon plus haute "
            "loopback, sinon plus haute IP).",
            *sorted(devices, key=lambda d: d.name),
            where=str(router_id),
            fix="router ospf <n>\n router-id <x.x.x.x unique>",
            scope="global",
        )
