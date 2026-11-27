"""ACL : existence, contenu, ordre des lignes, wildcards."""
from __future__ import annotations

from ..acl import FULL, UDP, Acl, int_to_ip, is_contiguous, looks_like_mask
from .base import check, finding

_USAGE = {"in": "en entrée de {}", "out": "en sortie de {}", "vty": "sur « {} »"}


def wildcard_findings(dev, wildcard: int, context: str, statement: str):
    """WC001 / WC002 pour un wildcard d'ACL ou de « network » OSPF/EIGRP."""
    if wildcard in (0, FULL) or is_contiguous(wildcard):
        return
    shown = int_to_ip(wildcard)
    if looks_like_mask(wildcard):
        inverse = int_to_ip(~wildcard & FULL)
        prefix = bin(wildcard).count("1")
        yield finding(
            "WC001",
            f"{context} : dans « {statement} », {shown} est un masque de sous-réseau, pas un "
            f"wildcard. Le wildcard d'un /{prefix} s'écrit {inverse}.",
            dev,
            where=context,
            fix=statement.replace(shown, inverse),
        )
    else:
        yield finding(
            "WC002",
            f"{context} : le wildcard {shown} de « {statement} » n'est pas contigu (il ne "
            "correspond pas à un réseau). C'est rarement voulu.",
            dev,
            where=context,
        )


def _permit_all_fix(acl) -> str:
    if acl.numbered:
        rule = "permit any" if acl.kind == "standard" else "permit ip any any"
        return f"access-list {acl.name} {rule}"
    rule = "permit any" if acl.kind == "standard" else "permit ip any any"
    return f"ip access-list {acl.kind} {acl.name}\n {rule}"


@check
def acl_usage(net):
    for dev in net:
        used = {ref.name for ref in dev.acl_refs}
        reported = set()
        for ref in dev.acl_refs:
            if ref.kind in ("nat", "autre"):
                continue  # NAT : voir nat.py ; autres usages : moins critiques
            usage = _USAGE[ref.kind].format(ref.where)
            acl = dev.acls.get(ref.name)
            if acl is None:
                consequence = (
                    "aucun filtrage n'est fait, tout passe"
                    if ref.kind in ("in", "out")
                    else "la restriction d'accès ne s'applique pas"
                )
                yield finding(
                    "ACL001",
                    f"L'ACL {ref.name} est appliquée {usage} mais elle n'existe pas : {consequence}.",
                    dev,
                    where=ref.where,
                )
            elif acl.entries and not acl.has_permit and (acl.name, ref.where) not in reported:
                reported.add((acl.name, ref.where))
                yield finding(
                    "ACL002",
                    f"L'ACL {acl.name} (appliquée {usage}) ne contient que des « deny ». Avec le "
                    "deny implicite à la fin, elle bloque TOUT. Ajoute un permit à la fin si tu "
                    "veux laisser passer le reste.",
                    dev,
                    where=ref.where,
                    fix=_permit_all_fix(acl),
                )
        for acl in dev.acls.values():
            if acl.name not in used:
                yield finding(
                    "ACL005",
                    f"L'ACL {acl.name} est définie mais n'est utilisée nulle part (ni access-group, "
                    "ni access-class, ni NAT) : elle ne fait rien.",
                    dev,
                    where=f"ACL {acl.name}",
                )


@check
def acl_content(net):
    for dev in net:
        for acl in dev.acls.values():
            entries = acl.entries
            for index, later in enumerate(entries):
                for earlier in entries[:index]:
                    if not earlier.covers(later):
                        continue
                    if earlier.action == later.action:
                        yield finding(
                            "ACL004",
                            f"ACL {acl.name} : la ligne {later.position} « {later.text} » ne sert à "
                            f"rien, la ligne {earlier.position} « {earlier.text} » fait déjà la "
                            "même chose.",
                            dev,
                            where=f"ACL {acl.name}",
                        )
                    else:
                        verb = "les autorise" if earlier.action == "permit" else "les bloque"
                        yield finding(
                            "ACL003",
                            f"ACL {acl.name} : la ligne {later.position} « {later.text} » ne sera "
                            f"jamais utilisée, la ligne {earlier.position} « {earlier.text} » "
                            f"attrape déjà tous ces paquets (et {verb}). Une ACL est lue de haut "
                            "en bas : mets la règle la plus précise en premier.",
                            dev,
                            where=f"ACL {acl.name}",
                        )
                    break
            for ace in entries:
                if not ace.ok:
                    continue
                for spec in (ace.src, ace.dst):
                    yield from wildcard_findings(dev, spec.wildcard, f"ACL {acl.name}", ace.text)


def _dhcp_fix(acl, rule: str) -> str:
    """Ajout en fin d'ACL si ça suffit, sinon insertion en tête (numéro de séquence)."""
    trial = Acl(acl.name, acl.kind, acl.numbered, list(acl.entries))
    trial.add(rule)
    if trial.may_permit(src=0, dst=FULL, proto=UDP, sport=68, dport=67):
        if acl.numbered:
            return f"access-list {acl.name} {rule}"
        return f"ip access-list {acl.kind} {acl.name}\n {rule}"
    return f"ip access-list {acl.kind} {acl.name}\n 1 {rule}"


@check
def acl_dhcp(net):
    """Une ACL en entrée sur un réseau de clients DHCP doit laisser passer DHCPDISCOVER."""
    for dev in net:
        for itf in dev.interfaces.values():
            if not itf.acl_in or itf.ip is None:
                continue
            acl = dev.acls.get(itf.acl_in)
            if acl is None or not acl.entries or not acl.has_permit:
                continue
            serves_dhcp = bool(itf.helpers) or any(
                pool.network and itf.ip.ip in pool.network for pool in dev.dhcp_pools.values()
            )
            if not serves_dhcp:
                continue
            if acl.may_permit(src=0, dst=FULL, proto=UDP, sport=68, dport=67):
                continue
            rule = "permit host 0.0.0.0" if acl.kind == "standard" else "permit udp any any eq bootps"
            yield finding(
                "ACL006",
                f"L'ACL {acl.name}, en entrée de {itf.short}, bloque les requêtes DHCP des clients "
                "(elles partent de 0.0.0.0 vers 255.255.255.255, port 67) : les PC de "
                f"{itf.ip.network} n'auront pas d'adresse. Autorise le DHCP avant les autres règles.",
                dev,
                where=itf.short,
                fix=_dhcp_fix(acl, rule),
            )
