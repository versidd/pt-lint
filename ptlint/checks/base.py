"""Socle commun des vérifications : le format d'un problème et l'enregistrement des règles."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from ..network import Endpoint, Network
from ..rules import RULES, Severity


@dataclass(frozen=True)
class Finding:
    """Un problème détecté."""

    rule: str
    message: str
    devices: Tuple[str, ...]
    where: str = ""
    fix: str = ""
    scope: str = "device"  # "device" (rangé sous un équipement) ou "global" (entre équipements)
    link: Optional[FrozenSet[Endpoint]] = None

    @property
    def severity(self) -> Severity:
        return RULES[self.rule].severity

    @property
    def title(self) -> str:
        return RULES[self.rule].title


Check = Callable[[Network], Iterable[Finding]]
CHECKS: List[Check] = []


def check(func: Check) -> Check:
    """Décorateur : enregistre une fonction de vérification."""
    CHECKS.append(func)
    return func


def finding(
    rule: str,
    message: str,
    *devices: object,
    where: str = "",
    fix: str = "",
    scope: Optional[str] = None,
    link: Optional[FrozenSet[Endpoint]] = None,
) -> Finding:
    if rule not in RULES:
        raise KeyError(f"règle inconnue : {rule}")
    names = tuple(dict.fromkeys(str(getattr(dev, "name", dev)) for dev in devices))
    if scope is None:
        scope = "device" if len(names) <= 1 else "global"
    return Finding(rule, message, names, where, fix, scope, link)


def is_ignored(rule_id: str, ignore: Iterable[str]) -> bool:
    """« SEC003 » ignore une règle, « SEC » ignore toute la famille."""
    return any(rule_id == item or (item.isalpha() and rule_id.startswith(item)) for item in ignore)


def run_checks(
    net: Network,
    ignore: Sequence[str] = (),
    min_severity: Severity = Severity.INFO,
    debug: bool = False,
) -> Tuple[List[Finding], List[str]]:
    """Lance toutes les vérifications. Renvoie (problèmes, plantages éventuels)."""
    findings: List[Finding] = []
    crashes: List[str] = []
    for func in CHECKS:
        try:
            findings.extend(func(net))
        except Exception as exc:  # une règle buggée ne doit pas tout casser
            if debug:
                raise
            crashes.append(
                f"La vérification « {func.__name__} » a planté ({exc!r}). "
                "Ouvre une issue avec ta config pour qu'on corrige ça."
            )
    unique = list(dict.fromkeys(findings))
    kept = [f for f in unique if f.severity >= min_severity and not is_ignored(f.rule, ignore)]
    kept.sort(key=lambda f: (-int(f.severity), f.rule, f.devices, f.where, f.message))
    return kept, crashes
