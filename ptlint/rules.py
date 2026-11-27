"""Catalogue des règles vérifiées par pt-lint (identifiant, gravité, description)."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Dict, List


class Severity(IntEnum):
    """Gravité d'un problème : plus la valeur est grande, plus c'est grave."""

    INFO = 1
    ATTENTION = 2
    ERREUR = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def english(self) -> str:
        return {1: "info", 2: "warning", 3: "error"}[int(self)]

    @classmethod
    def from_text(cls, text: str) -> "Severity":
        aliases = {
            "info": cls.INFO,
            "attention": cls.ATTENTION,
            "warning": cls.ATTENTION,
            "erreur": cls.ERREUR,
            "error": cls.ERREUR,
        }
        try:
            return aliases[text.strip().lower()]
        except KeyError:
            raise ValueError(f"gravité inconnue : {text}") from None


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    category: str
    title: str


I, A, E = Severity.INFO, Severity.ATTENTION, Severity.ERREUR

_CATALOGUE = {
    "Équipements": [
        ("DEV001", A, "Plusieurs équipements ont le même hostname"),
        ("DEV002", I, "Hostname laissé par défaut (Router, Switch…)"),
    ],
    "Interfaces": [
        ("IF001", E, "Interface avec une adresse IP mais éteinte (shutdown)"),
        ("IF002", E, "Sous-interfaces sur une interface physique éteinte"),
    ],
    "Adressage IP": [
        ("IP001", E, "Adresse IP en double"),
        ("IP002", A, "Réseaux qui se chevauchent avec des masques différents"),
    ],
    "Passerelles et routes statiques": [
        ("GW001", A, "ip default-gateway hors des réseaux du switch"),
        ("GW002", A, "ip default-gateway introuvable ou qui n'est pas un routeur"),
        ("GW003", I, "IP de gestion sans ip default-gateway"),
        ("RT001", A, "Route statique : next-hop dans aucun réseau connecté"),
        ("RT002", A, "Route statique : next-hop introuvable ou qui n'est pas un routeur"),
    ],
    "DHCP": [
        ("DHCP001", E, "default-router hors du réseau du pool"),
        ("DHCP002", A, "Pool sans default-router"),
        ("DHCP003", A, "default-router introuvable ou qui n'est pas un routeur"),
        ("DHCP004", A, "IP fixe dans la plage DHCP mais pas exclue"),
        ("DHCP005", E, "Passerelle sans ip helper-address vers le serveur DHCP"),
        ("DHCP006", A, "Aucune interface dans le réseau du pool"),
        ("DHCP007", A, "Masque du pool différent de celui de la passerelle"),
        ("DHCP008", I, "Pool sans dns-server"),
        ("DHCP009", A, "ip helper-address vers une adresse inconnue"),
    ],
    "ACL et wildcards": [
        ("ACL001", E, "ACL appliquée mais inexistante"),
        ("ACL002", E, "ACL appliquée sans aucun permit (elle bloque tout)"),
        ("ACL003", A, "Ligne d'ACL jamais atteinte (masquée par une ligne au-dessus)"),
        ("ACL004", I, "Ligne d'ACL redondante"),
        ("ACL005", I, "ACL définie mais jamais utilisée"),
        ("ACL006", A, "ACL en entrée qui bloque les requêtes DHCP"),
        ("WC001", A, "Masque de sous-réseau écrit à la place d'un wildcard"),
        ("WC002", I, "Wildcard non contigu"),
    ],
    "NAT": [
        ("NAT001", E, "NAT sans interface ip nat inside"),
        ("NAT002", E, "NAT sans interface ip nat outside"),
        ("NAT003", E, "ACL du NAT inexistante"),
        ("NAT004", E, "Pool ou interface du NAT inexistant(e)"),
        ("NAT005", A, "Réseau inside pas autorisé par l'ACL du NAT"),
        ("NAT006", I, "Routeur NAT sans route par défaut"),
        ("NAT007", A, "Interface du PAT pas en ip nat outside"),
    ],
    "Routage dynamique": [
        ("IGP001", A, "network qui ne correspond à aucune interface"),
        ("IGP002", I, "Interface pas annoncée par le protocole de routage"),
        ("IGP003", A, "Lien entre routeurs sans voisinage possible"),
        ("OSPF001", E, "Areas OSPF différentes sur un même lien"),
        ("OSPF002", E, "Timers hello/dead OSPF différents sur un même lien"),
        ("OSPF003", E, "Router-ID OSPF en double"),
        ("EIGRP001", E, "Numéros d'AS EIGRP différents sur un même lien"),
        ("RIP001", I, "RIP en version 1"),
        ("RIP002", A, "Versions RIP différentes sur un même lien"),
    ],
    "Sécurité et accès distant": [
        ("SEC001", A, "SSH impossible : pas de ip domain-name ou hostname par défaut"),
        ("SEC002", E, "login local sans aucun username"),
        ("SEC003", I, "Telnet autorisé sur les lignes vty"),
        ("SEC004", I, "enable password sans enable secret"),
        ("SEC005", I, "Mots de passe en clair (pas de service password-encryption)"),
    ],
    "Switching (nécessite show cdp neighbors)": [
        ("SW001", E, "Trunk d'un côté, access de l'autre"),
        ("SW002", E, "VLAN natif différent des deux côtés d'un trunk"),
        ("SW003", E, "Router-on-a-stick : le port du switch n'est pas en trunk"),
        ("SW004", E, "VLAN d'une sous-interface pas autorisé sur le trunk"),
        ("SW005", A, "VLAN autorisé d'un seul côté du trunk"),
        ("SW006", A, "Lien access entre deux switches avec des VLAN différents"),
        ("SW007", A, "Deux ports en dynamic auto : le lien reste en access"),
        ("SW008", E, "Modes EtherChannel incompatibles"),
        ("SW009", A, "EtherChannel configuré d'un seul côté"),
        ("SW010", A, "SVI dont le VLAN n'existe pas (show vlan brief)"),
    ],
}

ALL_RULES: List[Rule] = [
    Rule(rule_id, severity, category, title)
    for category, items in _CATALOGUE.items()
    for rule_id, severity, title in items
]
RULES: Dict[str, Rule] = {rule.id: rule for rule in ALL_RULES}
CATEGORIES: List[str] = list(_CATALOGUE)
