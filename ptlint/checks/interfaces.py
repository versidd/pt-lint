"""État des interfaces (shutdown)."""
from __future__ import annotations

from typing import Dict, List

from .. import ios
from ..model import Interface
from .base import check, finding


@check
def interface_state(net):
    for dev in net:
        subs_by_parent: Dict[str, List[Interface]] = {}
        for itf in dev.interfaces.values():
            if itf.shutdown and itf.addresses:
                yield finding(
                    "IF001",
                    f"{itf.short} a une adresse IP ({itf.addresses[0].with_prefixlen}) mais elle "
                    "est éteinte (shutdown) : rien ne passera par cette interface.",
                    dev,
                    where=itf.short,
                    fix=f"interface {itf.name}\n no shutdown",
                )
            if itf.is_subinterface and (itf.addresses or itf.dot1q_vlan is not None):
                parent = dev.interfaces.get(itf.parent)
                if parent is not None and parent.shutdown:
                    subs_by_parent.setdefault(parent.name, []).append(itf)
        for parent_name, subs in subs_by_parent.items():
            parent = dev.interfaces[parent_name]
            listing = ", ".join(s.short for s in sorted(subs, key=lambda s: ios.natural_key(s.name)))
            yield finding(
                "IF002",
                f"{parent.short} est éteinte (shutdown) alors qu'elle porte des sous-interfaces "
                f"({listing}) : aucune ne peut marcher tant que l'interface physique est coupée.",
                dev,
                where=parent.short,
                fix=f"interface {parent.name}\n no shutdown",
            )
