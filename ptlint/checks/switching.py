"""Liens de niveau 2 vus par CDP : trunks, VLAN natif, VLAN autorisés, EtherChannel."""
from __future__ import annotations

from collections import defaultdict

from .. import ios
from .base import check, finding

_KNOWN_MODES = {"access", "trunk", "dynamic auto", "dynamic desirable"}
_MODE_LABELS = {
    "access": "access",
    "trunk": "trunk",
    "dynamic auto": "dynamic auto (le mode par défaut)",
    "dynamic desirable": "dynamic desirable",
}
_EC_COMPATIBLE = {
    ("on", "on"),
    ("active", "active"),
    ("active", "passive"),
    ("passive", "active"),
    ("desirable", "desirable"),
    ("desirable", "auto"),
    ("auto", "desirable"),
}
_LACP, _PAGP = {"active", "passive"}, {"desirable", "auto"}


def port_mode(itf) -> str:
    mode = (itf.mode or "dynamic auto").lower()
    if mode.startswith("dynamic desirable"):
        return "dynamic desirable"
    if mode.startswith("dynamic"):
        return "dynamic auto"
    return mode


def operational_mode(a, b) -> str:
    """Ce que donne réellement le lien entre deux ports de switch (négociation DTP)."""
    mode_a, mode_b = port_mode(a), port_mode(b)
    if mode_a not in _KNOWN_MODES or mode_b not in _KNOWN_MODES:
        return "unknown"
    modes = {mode_a, mode_b}
    if modes == {"access"}:
        return "access"
    if modes == {"trunk"}:
        return "trunk"
    if modes == {"access", "trunk"}:
        return "mismatch"
    if "trunk" in modes:
        trunk_side = a if mode_a == "trunk" else b
        return "mismatch" if trunk_side.nonegotiate else "trunk"
    if "access" in modes:
        return "access"
    if "dynamic desirable" in modes:
        return "trunk"
    return "auto-auto"


def effective_port(dev, port):
    """Pour un membre d'EtherChannel, la config L2 (trunk, VLAN…) est sur l'interface Port-channel."""
    if port.channel_group is not None:
        channel = dev.interfaces.get(f"Port-channel{port.channel_group}")
        if channel is not None and channel.has_switchport_cmd:
            return channel
    return port


def vlans_in_use(net):
    """VLAN réellement utilisés : ports access configurés, sous-interfaces, SVI avec IP."""
    used = set()
    for dev in net:
        for itf in dev.interfaces.values():
            if dev.is_switchport(itf) and itf.access_vlan:
                used.add(itf.access_vlan)
            if itf.dot1q_vlan:
                used.add(itf.dot1q_vlan)
            if itf.svi_vlan and itf.addresses:
                used.add(itf.svi_vlan)
    return used


def _uses_vlans(dev) -> bool:
    return any(
        dev.is_switchport(itf) and ((itf.access_vlan or 1) != 1 or port_mode(itf) == "trunk")
        for itf in dev.interfaces.values()
    )


def _router_switch(router, rport, switch, sport, label, link):
    subs = [
        itf for itf in router.interfaces.values()
        if itf.is_subinterface and itf.parent == rport.name and itf.dot1q_vlan is not None
    ]
    if not subs:
        return
    vlans = sorted({itf.dot1q_vlan for itf in subs})
    mode = port_mode(sport)
    if mode != "trunk":
        yield finding(
            "SW003",
            f"{label} : {router.name} fait du router-on-a-stick sur {rport.short} (VLAN "
            f"{ios.format_vlan_list(vlans)}) mais le port {sport.short} de {switch.name} est en "
            f"{_MODE_LABELS.get(mode, mode)}. Un routeur ne négocie pas le trunk (DTP) : il faut "
            "forcer le trunk côté switch.",
            router,
            switch,
            where=f"{switch.name} {sport.short}",
            fix=f"! sur {switch.name}\ninterface {sport.name}\n switchport mode trunk",
            link=link,
        )
        return
    missing = [vlan for vlan in vlans if vlan not in sport.allowed]
    if missing:
        listing = ios.format_vlan_list(missing)
        several = len(missing) > 1
        yield finding(
            "SW004",
            f"{label} : le trunk de {switch.name} {sport.short} n'autorise pas "
            f"{'les VLAN' if several else 'le VLAN'} {listing}, alors que {router.name} a une "
            f"sous-interface pour {'ces VLAN' if several else 'ce VLAN'} : le trafic est jeté.",
            router,
            switch,
            where=f"{switch.name} {sport.short}",
            fix=f"! sur {switch.name}\ninterface {sport.name}\n switchport trunk allowed vlan add {listing}",
            link=link,
        )
    switch_native = sport.native_vlan
    native_subs = [itf for itf in subs if itf.dot1q_native]
    if native_subs:
        router_native = native_subs[0].dot1q_vlan
    elif rport.ip is not None:
        router_native = 1  # IP sur l'interface physique = trafic non tagué
    else:
        router_native = None
    if router_native is not None and router_native != switch_native:
        yield finding(
            "SW002",
            f"{label} : le VLAN natif (non tagué) est le {router_native} côté {router.name} mais "
            f"le {switch_native} côté {switch.name} : le trafic non tagué arrive dans le mauvais "
            "VLAN.",
            router,
            switch,
            where=f"{switch.name} {sport.short}",
            fix=f"! sur {switch.name}\ninterface {sport.name}\n switchport trunk native vlan {router_native}",
            link=link,
        )
    elif router_native is None:
        tagged = [itf for itf in subs if itf.dot1q_vlan == switch_native]
        if tagged:
            sub = tagged[0]
            yield finding(
                "SW002",
                f"{label} : {switch.name} envoie le VLAN {switch_native} sans tag (c'est son VLAN "
                f"natif) mais {router.name} {sub.short} attend ce VLAN tagué. Ajoute « native » sur "
                "la sous-interface ou change le VLAN natif du trunk.",
                router,
                switch,
                where=f"{router.name} {sub.short}",
                fix=f"! sur {router.name}\ninterface {sub.name}\n encapsulation dot1Q {switch_native} native",
                link=link,
            )


def _switch_switch(dev_a, port_a, dev_b, port_b, label, link, used):
    mode = operational_mode(port_a, port_b)
    if mode == "unknown":
        return
    if mode == "mismatch":
        if port_mode(port_a) == "trunk":
            (trunk_dev, trunk_port), (other_dev, other_port) = (dev_a, port_a), (dev_b, port_b)
        else:
            (trunk_dev, trunk_port), (other_dev, other_port) = (dev_b, port_b), (dev_a, port_a)
        other_mode = port_mode(other_port)
        detail = (
            " (avec « switchport nonegotiate », donc pas de DTP pour convaincre l'autre côté)"
            if trunk_port.nonegotiate and other_mode != "access"
            else ""
        )
        yield finding(
            "SW001",
            f"{label} : {trunk_dev.name} {trunk_port.short} est en trunk{detail} mais "
            f"{other_dev.name} {other_port.short} est en {_MODE_LABELS.get(other_mode, other_mode)}. "
            "Le lien ne transporte pas les VLAN correctement.",
            dev_a,
            dev_b,
            where=label,
            fix=f"! sur {other_dev.name}\ninterface {other_port.name}\n switchport mode trunk",
            link=link,
        )
        return
    if mode == "trunk":
        if port_a.native_vlan != port_b.native_vlan:
            yield finding(
                "SW002",
                f"{label} : VLAN natif {port_a.native_vlan} côté {dev_a.name} et "
                f"{port_b.native_vlan} côté {dev_b.name}. Le trafic non tagué passe d'un VLAN à "
                "l'autre (et CDP affiche « native VLAN mismatch »).",
                dev_a,
                dev_b,
                where=label,
                fix=f"! sur {dev_b.name}\ninterface {port_b.name}\n switchport trunk native vlan {port_a.native_vlan}",
                link=link,
            )
        allowed_a, allowed_b = port_a.allowed, port_b.allowed
        only_a = sorted((allowed_a - allowed_b) & used)
        only_b = sorted((allowed_b - allowed_a) & used)
        if only_a or only_b:
            parts = []
            fixes = []
            if only_a:
                listing = ios.format_vlan_list(only_a)
                parts.append(f"VLAN {listing} autorisé côté {dev_a.name} mais pas côté {dev_b.name}")
                fixes.append(f"! sur {dev_b.name}\ninterface {port_b.name}\n switchport trunk allowed vlan add {listing}")
            if only_b:
                listing = ios.format_vlan_list(only_b)
                parts.append(f"VLAN {listing} autorisé côté {dev_b.name} mais pas côté {dev_a.name}")
                fixes.append(f"! sur {dev_a.name}\ninterface {port_a.name}\n switchport trunk allowed vlan add {listing}")
            several = len(only_a) + len(only_b) > 1
            yield finding(
                "SW005",
                f"{label} : {' ; '.join(parts)}. "
                f"{'Ces VLAN ne passent' if several else 'Ce VLAN ne passe'} pas par ce trunk.",
                dev_a,
                dev_b,
                where=label,
                fix="\n".join(fixes),
                link=link,
            )
    elif mode == "auto-auto":
        if _uses_vlans(dev_a) or _uses_vlans(dev_b):
            vlan_a, vlan_b = port_a.effective_access_vlan, port_b.effective_access_vlan
            where_vlan = (
                f"dans le VLAN {vlan_a}" if vlan_a == vlan_b
                else f"(VLAN {vlan_a} d'un côté, {vlan_b} de l'autre)"
            )
            yield finding(
                "SW007",
                f"{label} : les deux ports sont en dynamic auto (le mode par défaut). Aucun des "
                f"deux ne demande le trunk, donc le lien reste en access {where_vlan}.",
                dev_a,
                dev_b,
                where=label,
                fix=f"! sur {dev_a.name}\ninterface {port_a.name}\n switchport mode trunk",
                link=link,
            )
    elif mode == "access":
        vlan_a, vlan_b = port_a.effective_access_vlan, port_b.effective_access_vlan
        if vlan_a != vlan_b:
            yield finding(
                "SW006",
                f"{label} : lien en access entre deux switches, VLAN {vlan_a} d'un côté et VLAN "
                f"{vlan_b} de l'autre. Les deux VLAN se retrouvent mélangés.",
                dev_a,
                dev_b,
                where=label,
                link=link,
            )


def _ec_reason(mode_a: str, mode_b: str) -> str:
    modes = {mode_a, mode_b}
    if modes == {"passive"}:
        return "aucun des deux ne lance la négociation LACP"
    if modes == {"auto"}:
        return "aucun des deux ne lance la négociation PAgP"
    if "on" in modes:
        return "« on » ne négocie pas alors que l'autre côté attend LACP ou PAgP"
    if modes & _LACP and modes & _PAGP:
        return "LACP et PAgP ne se comprennent pas"
    return "ces deux modes ne sont pas compatibles"


def _ec_mode_for(mode: str) -> str:
    """Mode à mettre en face d'un côté déjà configuré."""
    if mode in _PAGP:
        return "desirable"
    if mode == "on":
        return "on"
    return "active"


@check
def switch_links(net):
    used = vlans_in_use(net)
    channel_pairs = defaultdict(list)
    for link in net.links:
        dev_a, port_a = net.endpoint(link.a)
        dev_b, port_b = net.endpoint(link.b)
        if not (dev_a and port_a and dev_b and port_b):
            continue
        label = f"{dev_a.name} {port_a.short} ↔ {dev_b.name} {port_b.short}"

        if port_a.channel_group is not None or port_b.channel_group is not None:
            ends = sorted(
                [(dev_a, port_a), (dev_b, port_b)], key=lambda end: end[0].name
            )
            key = tuple((dev.name, port.channel_group, port.channel_mode) for dev, port in ends)
            channel_pairs[key].append((label, link.key, ends))

        switch_a, switch_b = dev_a.is_switchport(port_a), dev_b.is_switchport(port_b)
        l2_a, l2_b = effective_port(dev_a, port_a), effective_port(dev_b, port_b)
        if switch_a and switch_b:
            yield from _switch_switch(dev_a, l2_a, dev_b, l2_b, label, link.key, used)
        elif switch_a != switch_b:
            if switch_b:
                router, rport, switch, sport = dev_a, port_a, dev_b, l2_b
            else:
                router, rport, switch, sport = dev_b, port_b, dev_a, l2_a
            if router.is_l3 and not rport.is_subinterface:
                yield from _router_switch(router, rport, switch, sport, label, link.key)

    for key, members in channel_pairs.items():
        (name_a, group_a, mode_a), (name_b, group_b, mode_b) = key
        labels = ", ".join(label for label, _, _ in members)
        (dev_a, _), (dev_b, _) = members[0][2]
        if group_a is None or group_b is None:
            side = 0 if group_a is None else 1  # côté sans channel-group
            missing_dev = members[0][2][side][0]
            in_group, group, mode = (name_b, group_b, mode_b) if side == 0 else (name_a, group_a, mode_a)
            ports = [ends[side][1] for _, _, ends in members]
            commands = "\n".join(
                f"interface {port.name}\n channel-group {group} mode {_ec_mode_for(mode or 'on')}"
                for port in ports
            )
            yield finding(
                "SW009",
                f"{labels} : {in_group} met ce lien dans l'EtherChannel {group} (mode {mode}) mais "
                f"pas {missing_dev.name}. Configure le même EtherChannel des deux côtés.",
                dev_a,
                dev_b,
                where=labels,
                fix=f"! sur {missing_dev.name}\n{commands}",
                link=members[0][1],
            )
            continue
        if (mode_a, mode_b) in _EC_COMPATIBLE:
            continue
        yield finding(
            "SW008",
            f"EtherChannel {name_a} Po{group_a} ↔ {name_b} Po{group_b} ({labels}) : mode {mode_a} "
            f"d'un côté et {mode_b} de l'autre ; {_ec_reason(mode_a, mode_b)}, donc "
            "l'EtherChannel ne se monte pas.",
            dev_a,
            dev_b,
            where=labels,
            fix=(
                f"! sur {name_a}, sur chaque port du lien\n channel-group {group_a} mode active\n"
                f"! sur {name_b}, sur chaque port du lien\n channel-group {group_b} mode active"
            ),
            link=members[0][1],
        )


@check
def svi_vlans(net):
    for dev in net:
        if dev.vlan_db is None:
            continue
        for itf in dev.interfaces.values():
            vlan = itf.svi_vlan
            if vlan is None or not itf.addresses or vlan in dev.vlan_db:
                continue
            yield finding(
                "SW010",
                f"{itf.short} a une IP ({itf.addresses[0].with_prefixlen}) mais le VLAN {vlan} "
                "n'existe pas sur ce switch (absent de « show vlan brief ») : l'interface restera "
                "down.",
                dev,
                where=itf.short,
                fix=f"vlan {vlan}\n name <NOM>",
            )
