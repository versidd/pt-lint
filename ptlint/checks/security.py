"""Accès à distance (SSH/Telnet) et mots de passe."""
from __future__ import annotations

from ..model import DEFAULT_HOSTNAMES
from .base import check, finding


@check
def remote_access(net):
    for dev in net:
        vty = [block for block in dev.lines if block.kind == "vty"]

        ssh_lines = [b for b in vty if b.transport and "ssh" in b.transport]
        if ssh_lines:
            problems = []
            if not dev.domain_name:
                problems.append("il n'y a pas de « ip domain-name »")
            if dev.hostname.lower() in DEFAULT_HOSTNAMES:
                problems.append(f"le hostname est encore « {dev.hostname} »")
            if problems:
                yield finding(
                    "SEC001",
                    f"Les lignes vty acceptent SSH mais {' et '.join(problems)} : impossible de "
                    "générer les clés RSA (crypto key generate rsa), donc SSH ne marchera pas.",
                    dev,
                    where="SSH",
                    fix="ip domain-name lab.local\ncrypto key generate rsa general-keys modulus 1024\n"
                        "ip ssh version 2",
                )

        local = [block for block in dev.lines if block.login == "local"]
        if local and not dev.usernames:
            listing = ", ".join(f"« {block.text} »" for block in local)
            yield finding(
                "SEC002",
                f"{listing} : « login local » mais aucun « username » n'existe, personne ne pourra "
                "se connecter.",
                dev,
                where=local[0].text,
                fix="username admin secret <mot-de-passe>",
            )

        telnet = [b for b in vty if b.transport and ({"telnet", "all"} & set(b.transport))]
        if telnet:
            listing = ", ".join(f"« {block.text} »" for block in telnet)
            yield finding(
                "SEC003",
                f"{listing} : Telnet est autorisé. Telnet n'est pas chiffré, les mots de passe "
                "passent en clair : préfère SSH.",
                dev,
                where=telnet[0].text,
                fix=f"{telnet[0].text}\n transport input ssh",
            )

        if dev.enable_password and not dev.enable_secret:
            yield finding(
                "SEC004",
                "« enable password » est stocké en clair (ou avec un chiffrement très faible) : "
                "utilise « enable secret ».",
                dev,
                where="enable",
                fix="no enable password\nenable secret <mot-de-passe>",
            )

        if dev.cleartext and not dev.service_password_encryption:
            yield finding(
                "SEC005",
                f"Mots de passe en clair dans la config ({', '.join(dev.cleartext)}) : un simple "
                "« show run » les affiche.",
                dev,
                where="mots de passe",
                fix="service password-encryption",
            )
