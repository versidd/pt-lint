import unittest
from ipaddress import IPv4Address, IPv4Network

from helpers import device


class DeviceTypeTest(unittest.TestCase):
    def test_router(self):
        dev = device("""
            hostname R1
            interface GigabitEthernet0/0
             no ip address
            interface Vlan1
             no ip address
             shutdown
            """)
        self.assertEqual(dev.kind, "routeur")
        self.assertTrue(dev.is_l3)

    def test_l2_switch(self):
        dev = device("""
            hostname SW1
            interface FastEthernet0/1
            !
            interface Vlan1
             ip address 192.168.1.2 255.255.255.0
            """)
        self.assertEqual(dev.kind, "switch")
        self.assertFalse(dev.is_l3)
        self.assertTrue(dev.is_switchport(dev.interfaces["FastEthernet0/1"]))

    def test_multilayer_switch(self):
        dev = device("""
            hostname MLS1
            ip routing
            interface GigabitEthernet0/1
             no switchport
             ip address 10.0.0.1 255.255.255.252
            interface GigabitEthernet0/2
             switchport mode trunk
            """)
        self.assertEqual(dev.kind, "switch L3")
        self.assertFalse(dev.is_switchport(dev.interfaces["GigabitEthernet0/1"]))
        self.assertTrue(dev.is_switchport(dev.interfaces["GigabitEthernet0/2"]))


class InterfaceTest(unittest.TestCase):
    def test_switchport_fields(self):
        dev = device("""
            hostname SW1
            interface GigabitEthernet0/1
             switchport trunk native vlan 99
             switchport trunk allowed vlan 10,20
             switchport trunk allowed vlan add 30-31
             switchport mode trunk
             channel-group 1 mode active
            """)
        itf = dev.interfaces["GigabitEthernet0/1"]
        self.assertEqual(itf.mode, "trunk")
        self.assertEqual(itf.native_vlan, 99)
        self.assertEqual(itf.allowed, {10, 20, 30, 31})
        self.assertEqual((itf.channel_group, itf.channel_mode), (1, "active"))

    def test_router_fields(self):
        dev = device("""
            hostname R1
            interface GigabitEthernet0/0.10
             encapsulation dot1Q 10 native
             ip address 192.168.10.1 255.255.255.0
             ip address 192.168.11.1 255.255.255.0 secondary
             ip helper-address 10.0.0.1
             ip access-group 110 in
             ip nat inside
             standby 1 ip 192.168.10.254
            """)
        itf = dev.interfaces["GigabitEthernet0/0.10"]
        self.assertEqual((itf.dot1q_vlan, itf.dot1q_native), (10, True))
        self.assertEqual(len(itf.addresses), 2)
        self.assertEqual(itf.helpers, [IPv4Address("10.0.0.1")])
        self.assertEqual((itf.acl_in, itf.nat), ("110", "inside"))
        self.assertEqual(itf.virtual_ips, [IPv4Address("192.168.10.254")])


class GlobalConfigTest(unittest.TestCase):
    def test_dhcp_nat_routes_and_lines(self):
        dev = device("""
            hostname R1
            ip dhcp excluded-address 192.168.10.1 192.168.10.10
            ip dhcp pool LAN
             network 192.168.10.0 255.255.255.0
             default-router 192.168.10.1
             dns-server 8.8.8.8
            interface GigabitEthernet0/1
             ip address 203.0.113.2 255.255.255.252
             ip nat outside
            ip nat inside source list 1 interface GigabitEthernet0/1 overload
            ip route 0.0.0.0 0.0.0.0 203.0.113.1
            access-list 1 permit 192.168.10.0 0.0.0.255
            username admin secret 5 $1$abc
            line vty 0 4
             password cisco
             login local
             transport input ssh telnet
            """)
        pool = dev.dhcp_pools["LAN"]
        self.assertEqual(pool.network, IPv4Network("192.168.10.0/24"))
        self.assertTrue(dev.is_excluded(IPv4Address("192.168.10.5")))
        self.assertEqual(dev.nat_rules[0].interface, "GigabitEthernet0/1")
        self.assertTrue(dev.nat_rules[0].overload)
        self.assertEqual(dev.static_routes[0].next_hop, IPv4Address("203.0.113.1"))
        self.assertEqual(dev.lines[0].login, "local")
        self.assertEqual(dev.lines[0].transport, ["ssh", "telnet"])
        self.assertEqual(dev.usernames, ["admin"])
        self.assertEqual(dev.cleartext, ["line vty 0 4"])
        self.assertIn("1", {ref.name for ref in dev.acl_refs})

    def test_ospf_coverage_and_router_id(self):
        dev = device("""
            hostname R1
            interface Loopback0
             ip address 9.9.9.9 255.255.255.255
            interface GigabitEthernet0/0
             ip address 10.0.0.1 255.255.255.252
            interface GigabitEthernet0/1
             ip address 192.168.1.1 255.255.255.0
             ip ospf 1 area 2
            router ospf 1
             passive-interface default
             no passive-interface GigabitEthernet0/0
             network 10.0.0.0 0.0.0.3 area 0
            """)
        gi0 = dev.coverage(dev.interfaces["GigabitEthernet0/0"], "ospf")
        gi1 = dev.coverage(dev.interfaces["GigabitEthernet0/1"], "ospf")
        self.assertEqual((gi0[0].area, gi0[0].passive), (0, False))
        self.assertEqual((gi1[0].area, gi1[0].passive), (2, True))
        self.assertEqual(dev.ospf_router_id(dev.processes[0]), IPv4Address("9.9.9.9"))


if __name__ == "__main__":
    unittest.main()
