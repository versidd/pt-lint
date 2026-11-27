"""Les vérifications. Chaque module enregistre ses règles avec le décorateur ``@check``."""
from . import (  # l'import suffit à enregistrer les vérifications
    acls,
    addressing,
    devices,
    dhcp,
    gateways,
    interfaces,
    nat,
    routing,
    security,
    switching,
)
from .base import CHECKS, Finding, finding, is_ignored, run_checks

__all__ = ["CHECKS", "Finding", "finding", "is_ignored", "run_checks"]

MODULES = (acls, addressing, devices, dhcp, gateways, interfaces, nat, routing, security, switching)
