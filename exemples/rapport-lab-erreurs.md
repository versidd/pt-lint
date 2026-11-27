# Rapport pt-lint

Généré par **pt-lint 1.0.0** · 4 équipement(s) analysé(s) · 9 erreurs · 9 attentions · 3 infos

## Équipements

| Équipement | Type | Fichier | Problèmes | Sur des liens |
|---|---|---|---|---|
| **R1** | routeur | `R1.txt` | ✖ 3 ▲ 5 ● 1 | 2 |
| **R2** | routeur | `R2.txt` | ✖ 2 ▲ 1 ● 2 | 1 |
| **SW1** | switch | `SW1.txt` | — | 4 |
| **SW2** | switch | `SW2.txt` | ▲ 2 | 3 |

## Topologie

```mermaid
graph LR
    n_R1(["R1"])
    n_R2(["R2"])
    n_SW1["SW1"]
    n_SW2["SW2"]
    n_R1 ---|"Gi0/0 ↔ Fa0/1"| n_SW1
    n_R1 ---|"Se0/0/0 ↔ Se0/0/0"| n_R2
    n_SW1 ---|"Gi0/1 ↔ Gi0/1"| n_SW2
    n_ext_FAI["FAI"]:::externe
    n_R1 -.-|"Gi0/1"| n_ext_FAI
    n_ext_SW3["SW3"]:::externe
    n_R2 -.-|"Gi0/0"| n_ext_SW3
    linkStyle 0 stroke:#d73a49,stroke-width:3px
    linkStyle 1 stroke:#d73a49,stroke-width:3px
    linkStyle 2 stroke:#d73a49,stroke-width:3px
    classDef externe stroke-dasharray: 4 3,color:#777
```

_Liens en rouge : au moins une erreur sur ce lien. Pointillés : voisins CDP qui ne sont pas dans les fichiers analysés._

## Problèmes

### R1

| Gravité | Règle | Problème | Correction proposée |
|---|---|---|---|
| ✖ erreur | `ACL002` | L'ACL 10 (appliquée sur « line vty 0 4 ») ne contient que des « deny ». Avec le deny implicite à la fin, elle bloque TOUT. Ajoute un permit à la fin si tu veux laisser passer le reste. | `access-list 10 permit any` |
| ✖ erreur | `DHCP001` | Pool VLAN20 : le default-router 192.168.21.1 n'est pas dans le réseau du pool (192.168.20.0/24). Les PC recevront une passerelle injoignable. | `ip dhcp pool VLAN20`<br>` default-router 192.168.20.1` |
| ✖ erreur | `IF001` | Gi0/2 a une adresse IP (192.168.40.1/24) mais elle est éteinte (shutdown) : rien ne passera par cette interface. | `interface GigabitEthernet0/2`<br>` no shutdown` |
| ▲ attention | `ACL003` | ACL 110 : la ligne 2 « access-list 110 deny tcp 192.168.20.0 0.0.0.255 host 192.168.40.10 eq ftp » ne sera jamais utilisée, la ligne 1 « access-list 110 permit ip 192.168.20.0 0.0.0.255 any » attrape déjà tous ces paquets (et les autorise). Une ACL est lue de haut en bas : mets la règle la plus précise en premier. |  |
| ▲ attention | `ACL006` | L'ACL 110, en entrée de Gi0/0.20, bloque les requêtes DHCP des clients (elles partent de 0.0.0.0 vers 255.255.255.255, port 67) : les PC de 192.168.20.0/24 n'auront pas d'adresse. Autorise le DHCP avant les autres règles. | `access-list 110 permit udp any any eq bootps` |
| ▲ attention | `DHCP004` | Pool VLAN20 : 192.168.20.1 (R1 Gi0/0.20) est dans la plage distribuée mais pas exclue. Le DHCP risque de la donner à un PC, d'où un conflit d'IP. | `ip dhcp excluded-address 192.168.20.1` |
| ▲ attention | `NAT005` | Gi0/0.20 est en « ip nat inside » mais son réseau (192.168.20.0/24) n'est pas autorisé par l'ACL 1 du NAT : ces PC ne sortiront pas sur Internet. | `access-list 1 permit 192.168.20.0 0.0.0.255` |
| ▲ attention | `WC001` | OSPF 1 : dans « network 192.168.99.0 255.255.255.0 area 0 », 255.255.255.0 est un masque de sous-réseau, pas un wildcard. Le wildcard d'un /24 s'écrit 0.0.0.255. | `network 192.168.99.0 0.0.0.255 area 0` |
| ● info | `IGP002` | Gi0/0.99 (192.168.99.1/24) n'est annoncée par aucun protocole de routage (OSPF) : les autres routeurs ne connaîtront pas le réseau 192.168.99.0/24. | `router ospf 1`<br>` network 192.168.99.0 0.0.0.255 area 0` |

### R2

| Gravité | Règle | Problème | Correction proposée |
|---|---|---|---|
| ✖ erreur | `DHCP005` | Gi0/0 (192.168.30.1) est la passerelle de 192.168.30.0/24, dont le pool DHCP « LAN30 » est sur R1, mais elle n'a pas de « ip helper-address » : les demandes DHCP (broadcast) ne sortent pas du réseau, les PC n'auront pas d'adresse. | `interface GigabitEthernet0/0`<br>` ip helper-address 10.0.0.1` |
| ✖ erreur | `SEC002` | « line vty 0 4 » : « login local » mais aucun « username » n'existe, personne ne pourra se connecter. | `username admin secret <mot-de-passe>` |
| ▲ attention | `SEC001` | Les lignes vty acceptent SSH mais il n'y a pas de « ip domain-name » : impossible de générer les clés RSA (crypto key generate rsa), donc SSH ne marchera pas. | `ip domain-name lab.local`<br>`crypto key generate rsa general-keys modulus 1024`<br>`ip ssh version 2` |
| ● info | `SEC004` | « enable password » est stocké en clair (ou avec un chiffrement très faible) : utilise « enable secret ». | `no enable password`<br>`enable secret <mot-de-passe>` |
| ● info | `SEC005` | Mots de passe en clair dans la config (enable password, line con 0) : un simple « show run » les affiche. | `service password-encryption` |

### SW2

| Gravité | Règle | Problème | Correction proposée |
|---|---|---|---|
| ▲ attention | `GW002` | ip default-gateway 192.168.99.254 : aucun équipement n'a l'adresse 192.168.99.254 sur le réseau 192.168.99.0/24. Le routeur de ce réseau est 192.168.99.1 (R1 Gi0/0.99) : faute de frappe ? | `ip default-gateway 192.168.99.1` |
| ▲ attention | `SW010` | Vlan99 a une IP (192.168.99.2/24) mais le VLAN 99 n'existe pas sur ce switch (absent de « show vlan brief ») : l'interface restera down. | `vlan 99`<br>` name <NOM>` |

### Entre équipements

| Gravité | Règle | Problème | Correction proposée |
|---|---|---|---|
| ✖ erreur | `IP001` | L'adresse 192.168.99.2 est configurée plusieurs fois (SW1 Vlan99, SW2 Vlan99) : deux interfaces ne peuvent pas avoir la même IP, ça crée un conflit. |  |
| ✖ erreur | `OSPF001` | R1 Se0/0/0 ↔ R2 Se0/0/0 (10.0.0.0/30) : R1 met ce lien dans l'area 0 et R2 dans l'area 1. Les deux côtés d'un lien OSPF doivent être dans la même area, sinon pas de voisinage. | `! sur R2`<br>`router ospf 1`<br>` no network 10.0.0.0 0.0.0.3 area 1`<br>` network 10.0.0.0 0.0.0.3 area 0` |
| ✖ erreur | `SW002` | SW1 Gi0/1 ↔ SW2 Gi0/1 : VLAN natif 99 côté SW1 et 1 côté SW2. Le trafic non tagué passe d'un VLAN à l'autre (et CDP affiche « native VLAN mismatch »). | `! sur SW2`<br>`interface GigabitEthernet0/1`<br>` switchport trunk native vlan 99` |
| ✖ erreur | `SW003` | R1 Gi0/0 ↔ SW1 Fa0/1 : R1 fait du router-on-a-stick sur Gi0/0 (VLAN 10,20,99) mais le port Fa0/1 de SW1 est en dynamic auto (le mode par défaut). Un routeur ne négocie pas le trunk (DTP) : il faut forcer le trunk côté switch. | `! sur SW1`<br>`interface FastEthernet0/1`<br>` switchport mode trunk` |
| ▲ attention | `SW005` | SW1 Gi0/1 ↔ SW2 Gi0/1 : VLAN 20 autorisé côté SW1 mais pas côté SW2. Ce VLAN ne passe pas par ce trunk. | `! sur SW2`<br>`interface GigabitEthernet0/1`<br>` switchport trunk allowed vlan add 20` |

## Plan d'adressage

| Équipement | Interface | Adresse IP | Réseau | VLAN | Description | État |
|---|---|---|---|---|---|---|
| R1 | Gi0/0.10 | 192.168.10.1/24 | 192.168.10.0/24 | 10 | VLAN 10 - Admin | active |
| R1 | Gi0/0.20 | 192.168.20.1/24 | 192.168.20.0/24 | 20 | VLAN 20 - Eleves | active |
| R1 | Gi0/0.99 | 192.168.99.1/24 | 192.168.99.0/24 | 99 | VLAN 99 - Gestion | active |
| R1 | Gi0/1 | 203.0.113.2/30 | 203.0.113.0/30 |  | Vers FAI | active |
| R1 | Gi0/2 | 192.168.40.1/24 | 192.168.40.0/24 |  | LAN Serveurs | éteinte |
| R1 | Se0/0/0 | 10.0.0.1/30 | 10.0.0.0/30 |  | Vers R2 | active |
| R2 | Gi0/0 | 192.168.30.1/24 | 192.168.30.0/24 |  | LAN R2 | active |
| R2 | Se0/0/0 | 10.0.0.2/30 | 10.0.0.0/30 |  | Vers R1 | active |
| SW1 | Vlan99 | 192.168.99.2/24 | 192.168.99.0/24 | 99 | Gestion | active |
| SW2 | Vlan99 | 192.168.99.2/24 | 192.168.99.0/24 | 99 | Gestion | active |
