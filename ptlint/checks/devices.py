"""Identité des équipements (hostname)."""
from __future__ import annotations

from pathlib import Path

from ..model import DEFAULT_HOSTNAMES
from .base import check, finding


@check
def hostnames(net):
    for hostname, devices in net.duplicate_hostnames.items():
        files = ", ".join(Path(dev.source).name for dev in devices)
        yield finding(
            "DEV001",
            f"Le hostname « {hostname} » est utilisé par {len(devices)} équipements ({files}) : "
            "impossible de savoir qui est qui dans CDP, SSH ou les logs.",
            *devices,
            where=hostname,
            fix="hostname <nom-unique>",
            scope="global",
        )
    for dev in net:
        if dev.hostname_configured and dev.hostname.lower() in DEFAULT_HOSTNAMES:
            yield finding(
                "DEV002",
                f"Le hostname est resté « {dev.hostname} » : donne-lui un nom parlant "
                "(c'est aussi obligatoire pour générer les clés SSH).",
                dev,
                where="hostname",
                fix="hostname <nom>",
            )
