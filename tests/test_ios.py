import unittest

from ptlint import ios


class InterfaceNameTest(unittest.TestCase):
    def test_normalize(self):
        cases = {
            "Fas 0/1": "FastEthernet0/1",
            "fa0/1": "FastEthernet0/1",
            "Gig 0/0": "GigabitEthernet0/0",
            "gi0/0.10": "GigabitEthernet0/0.10",
            "Ser 0/0/0": "Serial0/0/0",
            "Se0/1/0": "Serial0/1/0",
            "Po1": "Port-channel1",
            "vlan 10": "Vlan10",
            "Lo0": "Loopback0",
            "Te1/0/1": "TenGigabitEthernet1/0/1",
            "GigabitEthernet0/0": "GigabitEthernet0/0",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(ios.normalize_ifname(raw), expected)

    def test_short(self):
        self.assertEqual(ios.short_ifname("GigabitEthernet0/0.10"), "Gi0/0.10")
        self.assertEqual(ios.short_ifname("FastEthernet0/24"), "Fa0/24")
        self.assertEqual(ios.short_ifname("Vlan99"), "Vlan99")

    def test_natural_sort(self):
        names = ["Fa0/10", "Fa0/2", "Fa0/1"]
        self.assertEqual(sorted(names, key=ios.natural_key), ["Fa0/1", "Fa0/2", "Fa0/10"])


class VlanListTest(unittest.TestCase):
    def test_parse_and_format(self):
        self.assertEqual(ios.parse_vlan_list("10,20-22"), {10, 20, 21, 22})
        self.assertEqual(ios.format_vlan_list({10, 20, 21, 22, 99}), "10,20-22,99")


class SectionsTest(unittest.TestCase):
    def test_cli_copy_paste_with_several_commands(self):
        text = (
            "R1#show running-config\n"
            "Building configuration...\n"
            "hostname R1\n"
            "interface GigabitEthernet0/0\n"
            " ip address 10.0.0.1 255.255.255.0\n"
            "end\n"
            "R1#show cdp neighbors\n"
            "Device ID    Local Intrfce   Holdtme    Capability   Platform    Port ID\n"
            "SW1          Gig 0/0          142            S       2960        Fas 0/1\n"
            "R1#show ip interface brief\n"
            "Interface   IP-Address   OK? Method Status   Protocol\n"
            "R1#show vlan brief\n"
            "VLAN Name                             Status    Ports\n"
            "10   ADMIN                            active    Fa0/2\n"
        )
        sections = ios.split_sections(text)
        config_lines = [line for _, line in sections.config]
        self.assertIn("hostname R1", config_lines)
        self.assertNotIn("Interface   IP-Address   OK? Method Status   Protocol", config_lines)
        self.assertEqual(len(ios.parse_cdp(sections.cdp)), 1)
        self.assertEqual(ios.parse_vlan_brief(sections.vlan), {10: "ADMIN"})

    def test_more_prompt_is_cleaned(self):
        text = (
            "interface FastEthernet0/1\n"
            " switchport mode access\n"
            " --More-- \x08\x08\x08\x08\x08\x08\x08\x08\x08         \x08\x08\x08\x08\x08\x08\x08\x08\x08"
            " switchport access vlan 10\n"
            "!\n"
        )
        root = ios.build_tree(ios.split_sections(text).config)
        interface = root.children[0]
        self.assertEqual(
            [child.text for child in interface.children],
            ["switchport mode access", "switchport access vlan 10"],
        )

    def test_banner_is_skipped(self):
        text = "banner motd ^C\ninterface piege\n^C\nhostname R1\n"
        root = ios.build_tree(ios.split_sections(text).config)
        self.assertEqual([node.text for node in root.children], ["banner motd", "hostname R1"])


class CdpTest(unittest.TestCase):
    def test_table_format(self):
        lines = [
            "Device ID    Local Intrfce   Holdtme    Capability   Platform    Port ID",
            "R1           Fas 0/1          151            R       C1900       Gig 0/0",
            "SW2          Gig 0/1          151          S I       2960        Gig 0/1",
            "UnNomVraimentTresLong.lab.local",
            "             Ser 0/0/0        151            R       C2900       Ser 0/0/1",
        ]
        entries = ios.parse_cdp(lines)
        self.assertEqual(
            [(e.neighbor, e.local_if, e.remote_if) for e in entries],
            [
                ("R1", "FastEthernet0/1", "GigabitEthernet0/0"),
                ("SW2", "GigabitEthernet0/1", "GigabitEthernet0/1"),
                ("UnNomVraimentTresLong.lab.local", "Serial0/0/0", "Serial0/0/1"),
            ],
        )

    def test_detail_format(self):
        lines = [
            "Device ID: SW1",
            "Entry address(es):",
            "  IP address: 192.168.99.2",
            "Platform: cisco 2960, Capabilities: Switch",
            "Interface: GigabitEthernet0/0, Port ID (outgoing port): FastEthernet0/1",
            "Holdtime: 162",
        ]
        entries = ios.parse_cdp(lines)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].remote_if, "FastEthernet0/1")
        self.assertEqual(entries[0].platform, "cisco 2960")


if __name__ == "__main__":
    unittest.main()
