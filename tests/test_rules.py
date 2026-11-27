"""Chaque règle a au moins un cas qui la déclenche, plus des cas qui ne doivent RIEN déclencher."""
import unittest

from helpers import cdp, findings, rules

from ptlint.rules import RULES

# --------------------------------------------------------------------------- briques de config

R1_LAN = """
hostname R1
interface GigabitEthernet0/0
 ip address 192.168.1.1 255.255.255.0
"""

SWITCH = """
hostname SW1
interface FastEthernet0/1
!
interface Vlan1
 ip address 192.168.1.2 255.255.255.0
"""

R1_R2_LINK = """
hostname R1
interface Serial0/0/0
 ip address 10.0.0.1 255.255.255.252
"""
R2_R1_LINK = """
hostname R2
interface Serial0/0/0
 ip address 10.0.0.2 255.255.255.252
"""

OSPF_R1 = R1_R2_LINK + "router ospf 1\n network 10.0.0.0 0.0.0.3 area 0\n"
OSPF_R2 = R2_R1_LINK + "router ospf 1\n network 10.0.0.0 0.0.0.3 area 0\n"


def switch_pair(port1, port2, extra1="", extra2=""):
    """Deux switches reliés par Gi0/1 (vus par CDP)."""
    sw1 = (
        "hostname SW1\ninterface FastEthernet0/2\n switchport access vlan 10\n switchport mode access\n"
        f"interface GigabitEthernet0/1\n{port1}\n{extra1}"
        + cdp("SW2          Gig 0/1          150            S       2960        Gig 0/1")
    )
    sw2 = (
        "hostname SW2\ninterface FastEthernet0/2\n switchport access vlan 20\n switchport mode access\n"
        f"interface GigabitEthernet0/1\n{port2}\n{extra2}"
        + cdp("SW1          Gig 0/1          150            S       2960        Gig 0/1")
    )
    return sw1, sw2


def router_on_a_stick(switch_port):
    router = (
        "hostname R1\n"
        "interface GigabitEthernet0/0\n no ip address\n"
        "interface GigabitEthernet0/0.10\n encapsulation dot1Q 10\n ip address 192.168.10.1 255.255.255.0\n"
        "interface GigabitEthernet0/0.20\n encapsulation dot1Q 20\n ip address 192.168.20.1 255.255.255.0\n"
        + cdp("SW1          Gig 0/0          150            S       2960        Fas 0/1")
    )
    switch = (
        f"hostname SW1\ninterface FastEthernet0/1\n{switch_port}\n"
        "interface FastEthernet0/2\n switchport access vlan 10\n switchport mode access\n"
        + cdp("R1           Fas 0/1          150            R       C1900       Gig 0/0")
    )
    return router, switch


# --------------------------------------------------------------------------- un cas positif par règle

POSITIVE = {
    "DEV001": [R1_LAN, R1_LAN.replace("192.168.1.1", "192.168.2.1")],
    "DEV002": [R1_LAN.replace("hostname R1", "hostname Router")],
    "IF001": [R1_LAN + " shutdown\n"],
    "IF002": [
        "hostname R1\ninterface GigabitEthernet0/0\n no ip address\n shutdown\n"
        "interface GigabitEthernet0/0.10\n encapsulation dot1Q 10\n ip address 192.168.10.1 255.255.255.0\n"
    ],
    "IP001": [R1_LAN, R1_LAN.replace("R1", "R2")],
    "IP002": [R1_LAN, R1_LAN.replace("R1", "R2").replace("192.168.1.1 255.255.255.0", "192.168.1.2 255.255.255.128")],
    "GW001": [SWITCH + "ip default-gateway 192.168.2.1\n"],
    "GW002": [R1_LAN, SWITCH + "ip default-gateway 192.168.1.254\n"],
    "GW003": [SWITCH],
    "RT001": [R1_LAN + "ip route 10.0.0.0 255.0.0.0 172.16.0.1\n"],
    "RT002": [
        "hostname R1\ninterface Gi0/0\n ip address 10.0.0.1 255.255.255.248\nip route 10.9.0.0 255.255.0.0 10.0.0.5\n",
        "hostname R2\ninterface Gi0/0\n ip address 10.0.0.2 255.255.255.248\n",
    ],
    "DHCP001": [R1_LAN + "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.2.1\n"],
    "DHCP002": [R1_LAN + "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n"],
    "DHCP003": [R1_LAN + "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.254\n"],
    "DHCP004": [R1_LAN + "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n"],
    "DHCP005": [
        OSPF_R1 + "ip dhcp pool LAN2\n network 192.168.2.0 255.255.255.0\n default-router 192.168.2.1\n",
        OSPF_R2 + "interface GigabitEthernet0/0\n ip address 192.168.2.1 255.255.255.0\n",
    ],
    "DHCP006": [R1_LAN + "ip dhcp pool P\n network 192.168.50.0 255.255.255.0\n default-router 192.168.50.1\n"],
    "DHCP007": [
        R1_LAN.replace("255.255.255.0", "255.255.255.128")
        + "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n"
    ],
    "DHCP008": [R1_LAN + "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n"],
    "DHCP009": [R1_LAN + " ip helper-address 172.16.99.9\n"],
    "ACL001": [R1_LAN + " ip access-group 50 in\n"],
    "ACL002": [R1_LAN + " ip access-group 10 out\naccess-list 10 deny 10.0.0.0 0.255.255.255\n"],
    "ACL003": [
        R1_LAN + " ip access-group 101 in\n"
        "access-list 101 permit ip any any\naccess-list 101 deny tcp any any eq www\n"
    ],
    "ACL004": [
        R1_LAN + " ip access-group 101 in\n"
        "access-list 101 permit ip any any\naccess-list 101 permit tcp any any eq www\n"
    ],
    "ACL005": [R1_LAN + "access-list 5 permit any\n"],
    "ACL006": [
        R1_LAN + " ip access-group 120 in\n"
        "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n"
        "access-list 120 permit ip 192.168.1.0 0.0.0.255 any\n"
    ],
    "WC001": [R1_LAN + " ip access-group 10 in\naccess-list 10 permit 192.168.1.0 255.255.255.0\n"],
    "WC002": [R1_LAN + " ip access-group 10 in\naccess-list 10 permit 192.168.1.0 0.0.255.0\n"],
    "NAT001": [
        "hostname R1\ninterface Gi0/1\n ip address 203.0.113.2 255.255.255.252\n ip nat outside\n"
        "ip nat inside source list 1 interface GigabitEthernet0/1 overload\naccess-list 1 permit any\n"
    ],
    "NAT002": [R1_LAN + " ip nat inside\nip nat inside source list 1 interface Gi0/0 overload\n"],
    "NAT003": [R1_LAN + " ip nat inside\nip nat inside source list 7 pool PUB\n"],
    "NAT004": [R1_LAN + " ip nat inside\nip nat inside source list 1 pool PUB overload\naccess-list 1 permit any\n"],
    "NAT005": [
        R1_LAN + " ip nat inside\ninterface Gi0/1\n ip address 203.0.113.2 255.255.255.252\n ip nat outside\n"
        "ip nat inside source list 1 interface GigabitEthernet0/1 overload\n"
        "access-list 1 permit 192.168.2.0 0.0.0.255\nip route 0.0.0.0 0.0.0.0 203.0.113.1\n"
    ],
    "NAT006": [
        R1_LAN + " ip nat inside\ninterface Gi0/1\n ip address 203.0.113.2 255.255.255.252\n ip nat outside\n"
        "ip nat inside source list 1 interface GigabitEthernet0/1 overload\naccess-list 1 permit any\n"
    ],
    "NAT007": [
        R1_LAN + " ip nat inside\ninterface Gi0/1\n ip address 203.0.113.2 255.255.255.252\n"
        "interface Gi0/2\n ip address 198.51.100.2 255.255.255.252\n ip nat outside\n"
        "ip nat inside source list 1 interface GigabitEthernet0/1 overload\naccess-list 1 permit any\n"
    ],
    "IGP001": [R1_LAN + "router ospf 1\n network 172.16.0.0 0.0.255.255 area 0\n"],
    "IGP002": [OSPF_R1 + "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n"],
    "IGP003": [OSPF_R1, R2_R1_LINK + "router ospf 1\n network 192.168.99.0 0.0.0.255 area 0\n"],
    "OSPF001": [OSPF_R1, OSPF_R2.replace("area 0", "area 1")],
    "OSPF002": [OSPF_R1.replace("255.255.255.252", "255.255.255.252\n ip ospf hello-interval 5"), OSPF_R2],
    "OSPF003": [
        OSPF_R1.replace("router ospf 1", "router ospf 1\n router-id 1.1.1.1"),
        OSPF_R2.replace("router ospf 1", "router ospf 1\n router-id 1.1.1.1"),
    ],
    "EIGRP001": [
        R1_R2_LINK + "router eigrp 10\n network 10.0.0.0 0.0.0.3\n",
        R2_R1_LINK + "router eigrp 20\n network 10.0.0.0 0.0.0.3\n",
    ],
    "RIP001": [R1_R2_LINK + "router rip\n network 10.0.0.0\n"],
    "RIP002": [
        R1_R2_LINK + "router rip\n version 2\n network 10.0.0.0\n",
        R2_R1_LINK + "router rip\n network 10.0.0.0\n",
    ],
    "SEC001": [R1_LAN + "username a secret 5 x\nline vty 0 4\n login local\n transport input ssh\n"],
    "SEC002": [R1_LAN + "ip domain-name lab.local\nline vty 0 4\n login local\n transport input ssh\n"],
    "SEC003": [R1_LAN + "line vty 0 4\n password 7 0822455D0A16\n login\n transport input telnet\n"],
    "SEC004": [R1_LAN + "enable password 7 0822455D0A16\n"],
    "SEC005": [R1_LAN + "line con 0\n password cisco\n login\n"],
    "SW001": list(switch_pair(" switchport mode trunk", " switchport mode access")),
    "SW002": list(switch_pair(" switchport mode trunk\n switchport trunk native vlan 99", " switchport mode trunk")),
    "SW003": list(router_on_a_stick(" switchport access vlan 10\n switchport mode access")),
    "SW004": list(router_on_a_stick(" switchport mode trunk\n switchport trunk allowed vlan 10")),
    "SW005": list(switch_pair(" switchport mode trunk\n switchport trunk allowed vlan 10", " switchport mode trunk")),
    "SW006": list(switch_pair(" switchport mode access\n switchport access vlan 10",
                              " switchport mode access\n switchport access vlan 20")),
    "SW007": list(switch_pair("", "")),
    "SW008": list(switch_pair(" switchport mode trunk\n channel-group 1 mode active",
                              " switchport mode trunk\n channel-group 1 mode desirable")),
    "SW009": list(switch_pair(" switchport mode trunk\n channel-group 1 mode active", " switchport mode trunk")),
    "SW010": [
        SWITCH + "interface Vlan99\n ip address 192.168.99.2 255.255.255.0\nip default-gateway 192.168.99.1\n"
        "\nSW1#show vlan brief\nVLAN Name                             Status    Ports\n"
        "1    default                          active    Fa0/1\n"
    ],
}


class EveryRuleIsTestedTest(unittest.TestCase):
    def test_catalogue_is_covered(self):
        self.assertEqual(set(POSITIVE), set(RULES))

    def test_each_rule_triggers(self):
        for rule_id, configs in POSITIVE.items():
            with self.subTest(rule=rule_id):
                self.assertIn(rule_id, rules(*configs))

    def test_every_finding_has_a_message(self):
        for rule_id, configs in POSITIVE.items():
            for item in findings(*configs):
                with self.subTest(rule=item.rule):
                    self.assertTrue(item.message)
                    self.assertTrue(item.devices)


class MessageDetailsTest(unittest.TestCase):
    """Le contenu compte aussi : bon équipement, bonne commande."""

    def first(self, rule_id, *configs):
        return next(item for item in findings(*configs) if item.rule == rule_id)

    def test_etherchannel_on_one_side_only(self):
        item = self.first("SW009", *POSITIVE["SW009"])
        self.assertIn("SW1 met ce lien dans l'EtherChannel 1", item.message)
        self.assertTrue(item.fix.startswith("! sur SW2"))
        self.assertIn("channel-group 1 mode active", item.fix)

    def test_native_vlan_fix_targets_the_other_switch(self):
        item = self.first("SW002", *POSITIVE["SW002"])
        self.assertIn("! sur SW2", item.fix)
        self.assertIn("switchport trunk native vlan 99", item.fix)

    def test_ospf_area_fix_moves_the_non_backbone_side(self):
        item = self.first("OSPF001", *POSITIVE["OSPF001"])
        self.assertIn("! sur R2", item.fix)
        self.assertIn("network 10.0.0.0 0.0.0.3 area 0", item.fix)

    def test_static_route_typo_suggests_the_neighbour(self):
        item = self.first("RT002", *POSITIVE["RT002"])
        self.assertEqual(item.fix, "ip route 10.9.0.0 255.255.0.0 10.0.0.2")

    def test_dhcp_relay_points_to_the_server(self):
        item = self.first("DHCP005", *POSITIVE["DHCP005"])
        self.assertEqual(item.devices[0], "R2")
        self.assertIn("ip helper-address 10.0.0.1", item.fix)


# --------------------------------------------------------------------------- pas de fausses alertes


class NoFalsePositiveTest(unittest.TestCase):
    def assertQuiet(self, *configs, ignore=()):
        found = {r for r in rules(*configs) if r not in ignore}
        self.assertEqual(found, set())

    def test_trunk_against_dynamic_auto_forms_a_trunk(self):
        sw1, sw2 = switch_pair(" switchport mode trunk", "")
        self.assertNotIn("SW001", rules(sw1, sw2))

    def test_dynamic_auto_on_both_sides_without_vlans(self):
        sw1 = "hostname SW1\ninterface GigabitEthernet0/1\n" + cdp(
            "SW2          Gig 0/1          150            S       2960        Gig 0/1")
        sw2 = "hostname SW2\ninterface GigabitEthernet0/1\n" + cdp(
            "SW1          Gig 0/1          150            S       2960        Gig 0/1")
        self.assertQuiet(sw1, sw2)

    def test_lacp_active_passive_is_fine(self):
        sw1, sw2 = switch_pair(" switchport mode trunk\n channel-group 1 mode active",
                               " switchport mode trunk\n channel-group 1 mode passive")
        found = rules(sw1, sw2)
        self.assertNotIn("SW008", found)
        self.assertNotIn("SW009", found)

    def test_etherchannel_config_on_port_channel_interface(self):
        po = "interface Port-channel1\n switchport mode trunk\n switchport trunk native vlan 99\n"
        sw1, sw2 = switch_pair(" channel-group 1 mode active", " channel-group 1 mode active",
                               extra1=po, extra2=po)
        self.assertQuiet(sw1, sw2)

    def test_router_on_a_stick_ok(self):
        self.assertQuiet(*router_on_a_stick(" switchport mode trunk"))

    def test_acl_specific_before_general(self):
        self.assertQuiet(
            R1_LAN + " ip access-group 101 in\n"
            "access-list 101 deny tcp any any eq www\naccess-list 101 permit ip any any\n"
        )

    def test_dhcp_server_on_the_lan(self):
        self.assertQuiet(
            R1_LAN + "ip dhcp excluded-address 192.168.1.1 192.168.1.10\n"
            "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n"
            " dns-server 8.8.8.8\n"
        )

    def test_dhcp_relay_ok(self):
        self.assertQuiet(
            OSPF_R1 + "ip dhcp excluded-address 192.168.2.1\n"
            "ip dhcp pool LAN2\n network 192.168.2.0 255.255.255.0\n default-router 192.168.2.1\n"
            " dns-server 8.8.8.8\n",
            OSPF_R2 + "interface GigabitEthernet0/0\n ip address 192.168.2.1 255.255.255.0\n"
            " ip helper-address 10.0.0.1\n",
            ignore={"IGP002"},
        )

    def test_hsrp_virtual_ip_is_a_valid_gateway(self):
        self.assertQuiet(
            R1_LAN + " standby 1 ip 192.168.1.254\n"
            "ip dhcp excluded-address 192.168.1.1 192.168.1.10\n"
            "ip dhcp excluded-address 192.168.1.254\n"
            "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.254\n"
            " dns-server 8.8.8.8\n"
        )

    def test_unknown_next_hop_owner_is_not_reported(self):
        # Le FAI n'est pas dans les fichiers : on ne peut pas savoir, donc on ne dit rien.
        self.assertQuiet(
            "hostname R1\ninterface Gi0/1\n ip address 203.0.113.2 255.255.255.252\n"
            "ip route 0.0.0.0 0.0.0.0 203.0.113.1\n"
        )

    def test_nat_inside_transit_link_not_in_acl(self):
        self.assertQuiet(
            R1_LAN + " ip nat inside\ninterface Se0/0/0\n ip address 10.0.0.1 255.255.255.252\n ip nat inside\n"
            "interface Gi0/1\n ip address 203.0.113.2 255.255.255.252\n ip nat outside\n"
            "ip nat inside source list 1 interface GigabitEthernet0/1 overload\n"
            "access-list 1 permit 192.168.1.0 0.0.0.255\nip route 0.0.0.0 0.0.0.0 203.0.113.1\n"
        )

    def test_ospf_process_ids_may_differ(self):
        self.assertQuiet(OSPF_R1, OSPF_R2.replace("router ospf 1", "router ospf 7"))

    def test_passive_lan_interface(self):
        self.assertQuiet(
            OSPF_R1 + "interface GigabitEthernet0/0\n ip address 192.168.1.1 255.255.255.0\n"
            "router ospf 1\n passive-interface GigabitEthernet0/0\n network 192.168.1.0 0.0.0.255 area 0\n",
            OSPF_R2,
        )

    def test_switch_with_correct_gateway(self):
        self.assertQuiet(R1_LAN, SWITCH + "ip default-gateway 192.168.1.1\n")

    def test_dhcp_allowed_by_inbound_acl(self):
        self.assertQuiet(
            R1_LAN + " ip access-group 120 in\n"
            "ip dhcp excluded-address 192.168.1.1\n"
            "ip dhcp pool P\n network 192.168.1.0 255.255.255.0\n default-router 192.168.1.1\n"
            " dns-server 8.8.8.8\n"
            "access-list 120 permit udp any any eq bootps\n"
            "access-list 120 permit ip 192.168.1.0 0.0.0.255 any\n"
        )


if __name__ == "__main__":
    unittest.main()
