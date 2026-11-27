import unittest

from ptlint.acl import FULL, UDP, Acl, ip_to_int, is_contiguous, looks_like_mask, parse_ace


def ip(text):
    return ip_to_int(text)


class WildcardTest(unittest.TestCase):
    def test_contiguous(self):
        self.assertTrue(is_contiguous(ip("0.0.0.255")))
        self.assertTrue(is_contiguous(ip("0.0.15.255")))
        self.assertTrue(is_contiguous(0))
        self.assertFalse(is_contiguous(ip("255.255.255.0")))

    def test_mask_instead_of_wildcard(self):
        self.assertTrue(looks_like_mask(ip("255.255.255.0")))
        self.assertTrue(looks_like_mask(ip("255.255.255.252")))
        self.assertFalse(looks_like_mask(ip("0.0.0.255")))
        self.assertFalse(looks_like_mask(ip("0.0.255.0")))  # non contigu, mais pas un masque


class ParseTest(unittest.TestCase):
    def test_standard(self):
        ace = parse_ace("permit 192.168.10.0 0.0.0.255", "standard", 1)
        self.assertTrue(ace.ok)
        self.assertTrue(ace.src.matches(ip("192.168.10.42")))
        self.assertFalse(ace.src.matches(ip("192.168.11.1")))

    def test_standard_single_address_means_host(self):
        ace = parse_ace("deny 10.0.0.5", "standard", 1)
        self.assertEqual(ace.src.wildcard, 0)

    def test_extended_with_named_ports(self):
        ace = parse_ace("deny tcp 192.168.20.0 0.0.0.255 host 192.168.40.10 eq ftp", "extended", 1)
        self.assertTrue(ace.ok)
        self.assertEqual(ace.protocol, 6)
        self.assertTrue(ace.dst_ports.contains(21))

    def test_extended_range_and_extras(self):
        ace = parse_ace("permit tcp any any range 1000 2000 established log", "extended", 1)
        self.assertTrue(ace.ok)
        self.assertTrue(ace.dst_ports.contains(1500))
        self.assertEqual(ace.extras, frozenset({"established"}))

    def test_unknown_syntax_is_not_ok(self):
        ace = parse_ace("permit object-group WEB any any", "extended", 1)
        self.assertFalse(ace.ok)


class CoverTest(unittest.TestCase):
    def ace(self, text, kind="extended"):
        return parse_ace(text, kind, 1)

    def test_general_covers_specific(self):
        general = self.ace("permit ip 192.168.20.0 0.0.0.255 any")
        specific = self.ace("deny tcp 192.168.20.0 0.0.0.255 host 192.168.40.10 eq ftp")
        self.assertTrue(general.covers(specific))
        self.assertFalse(specific.covers(general))

    def test_ports(self):
        self.assertTrue(self.ace("permit tcp any any gt 1023").covers(self.ace("deny tcp any any eq 8080")))
        self.assertFalse(self.ace("permit tcp any any eq 80").covers(self.ace("deny tcp any any")))

    def test_icmp_type_is_more_specific(self):
        self.assertTrue(self.ace("permit icmp any any").covers(self.ace("deny icmp any any echo")))
        self.assertFalse(self.ace("permit icmp any any echo").covers(self.ace("deny icmp any any")))

    def test_standard(self):
        self.assertTrue(self.ace("permit any", "standard").covers(self.ace("deny host 10.0.0.1", "standard")))


class SimulationTest(unittest.TestCase):
    def acl(self, *lines, kind="extended"):
        acl = Acl("X", kind)
        for line in lines:
            acl.add(line)
        return acl

    def dhcp_allowed(self, acl):
        return acl.may_permit(src=0, dst=FULL, proto=UDP, sport=68, dport=67)

    def test_dhcp_blocked_by_source_filter(self):
        self.assertFalse(self.dhcp_allowed(self.acl("permit ip 192.168.20.0 0.0.0.255 any")))

    def test_dhcp_allowed(self):
        self.assertTrue(self.dhcp_allowed(self.acl("permit udp any any eq bootps", "deny ip any any")))
        self.assertTrue(self.dhcp_allowed(self.acl("deny tcp any any eq 23", "permit ip any any")))

    def test_first_match_wins(self):
        acl = self.acl("deny ip any any", "permit udp any any eq bootps")
        self.assertFalse(self.dhcp_allowed(acl))


if __name__ == "__main__":
    unittest.main()
