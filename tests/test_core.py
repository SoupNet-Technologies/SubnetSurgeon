"""Headless unittest suite for sntss.core — no display required."""

import unittest

from sntss import core


def raises(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return True
    return False


class ParsingTests(unittest.TestCase):
    def test_parse_ip_accepts_v4_and_v6(self):
        self.assertEqual(str(core.parse_ip("192.168.0.1")), "192.168.0.1")
        self.assertEqual(str(core.parse_ip("2001:db8::1")), "2001:db8::1")

    def test_parse_ip_rejects_garbage(self):
        self.assertTrue(raises(core.parse_ip, "999.1.2.3"))
        self.assertTrue(raises(core.parse_ip, "not-an-ip"))

    def test_parse_network_accepts_cidr_and_mask(self):
        n = core.parse_network("192.168.0.0/255.255.255.0")
        self.assertEqual(n.prefixlen, 24)
        self.assertEqual(core.parse_network("10.0.0.0/8").prefixlen, 8)

    def test_mask_to_prefix_dotted_and_bare(self):
        self.assertEqual(core.mask_to_prefix("255.255.255.0"), 24)
        self.assertEqual(core.mask_to_prefix("24"), 24)
        self.assertEqual(core.mask_to_prefix("0"), 0)

    def test_mask_to_prefix_range_checked(self):
        self.assertTrue(raises(core.mask_to_prefix, "33"))
        self.assertTrue(raises(core.mask_to_prefix, "-1"))

    def test_mask_to_prefix_rejects_non_contiguous_v4(self):
        self.assertTrue(raises(core.mask_to_prefix, "255.0.255.0"))

    def test_prefix_to_mask(self):
        self.assertEqual(core.prefix_to_mask(24), "255.255.255.0")
        self.assertEqual(core.prefix_to_mask(0), "0.0.0.0")
        self.assertEqual(core.prefix_to_mask(32), "255.255.255.255")

    def test_require_cidr(self):
        self.assertEqual(core.require_cidr("24"), 24)
        self.assertTrue(raises(core.require_cidr, "abc"))
        self.assertTrue(raises(core.require_cidr, "33"))

    def test_v6_prefix_from_mask(self):
        self.assertEqual(core.v6_prefix_from_mask("ffff:ffff:ffff::"), 48)
        self.assertEqual(
            core.v6_prefix_from_mask("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), 128)
        self.assertEqual(core.v6_prefix_from_mask("::"), 0)

    def test_v6_prefix_from_mask_rejects_non_contiguous(self):
        self.assertTrue(raises(core.v6_prefix_from_mask, "ffff:ffff:ffff:0fff::"))


class SubnetIdTests(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(core.subnet_id("192.168.0.77", "255.255.255.0"),
                         "192.168.0.0")
        self.assertEqual(core.subnet_id("10.1.2.3", "255.0.0.0"), "10.0.0.0")
        self.assertEqual(core.subnet_id("172.16.5.9", "255.255.240.0"),
                         "172.16.0.0")

    def test_cidr_mask_form(self):
        self.assertEqual(core.subnet_id("192.168.0.77", "24"), "192.168.0.0")

    def test_invalid(self):
        self.assertTrue(raises(core.subnet_id, "999.1.2.3", "24"))
        self.assertTrue(raises(core.subnet_id, "1.2.3.4", "999.999.999.999"))


class BroadcastAndNetworkTests(unittest.TestCase):
    def test_broadcast(self):
        self.assertEqual(core.broadcast_address("192.168.0.5", "24"),
                         "192.168.0.255")
        self.assertEqual(core.broadcast_address("10.0.0.1", "8"), "10.255.255.255")

    def test_network_address_alias(self):
        self.assertEqual(core.network_address("192.168.0.5", "24"),
                         "192.168.0.0")


class RangeAndUsableTests(unittest.TestCase):
    def test_ip_range(self):
        self.assertEqual(core.ip_range("192.168.0.5", "24"),
                         ("192.168.0.0", "192.168.0.255"))

    def test_first_last_usable_typical(self):
        self.assertEqual(core.first_usable("192.168.0.5", "24"), "192.168.0.1")
        self.assertEqual(core.last_usable("192.168.0.5", "24"), "192.168.0.254")

    def test_first_last_usable_31(self):
        # RFC 3021: both addresses usable on a point-to-point link
        self.assertEqual(core.first_usable("10.0.0.0", "31"), "10.0.0.0")
        self.assertEqual(core.last_usable("10.0.0.0", "31"), "10.0.0.1")
        self.assertEqual(core.usable_hosts("10.0.0.0", "31"), 2)

    def test_first_last_usable_32(self):
        self.assertEqual(core.first_usable("8.8.8.8", "32"), "8.8.8.8")
        self.assertEqual(core.last_usable("8.8.8.8", "32"), "8.8.8.8")
        self.assertEqual(core.usable_hosts("8.8.8.8", "32"), 1)

    def test_usable_hosts_30(self):
        self.assertEqual(core.usable_hosts("192.168.0.0", "255.255.255.252"), 2)

    def test_usable_hosts_24(self):
        self.assertEqual(core.usable_hosts("192.168.0.5", "24"), 254)

    def test_default_gateway_is_first_usable(self):
        self.assertEqual(core.default_gateway("192.168.0.10", "24"), "192.168.0.1")


class MembershipTests(unittest.TestCase):
    def test_in_subnet_true(self):
        self.assertTrue(core.in_subnet("192.168.1.5", "192.168.1.0/24"))

    def test_in_subnet_false(self):
        self.assertFalse(core.in_subnet("10.0.0.1", "192.168.1.0/24"))

    def test_in_subnet_mask_form(self):
        self.assertTrue(core.in_subnet("192.168.1.5", "192.168.1.0/255.255.255.0"))

    def test_in_subnet_version_mismatch(self):
        self.assertTrue(raises(core.in_subnet, "1.2.3.4", "2001:db8::/64"))

    def test_same_subnet_true(self):
        self.assertTrue(core.same_subnet("192.168.0.5", "192.168.7.5",
                                         "255.255.0.0"))

    def test_same_subnet_false(self):
        self.assertFalse(core.same_subnet("192.168.0.5", "10.168.0.5",
                                          "255.255.0.0"))

    def test_same_subnet_cidr(self):
        self.assertTrue(core.same_subnet("192.168.0.5", "192.168.0.250", "24"))
        self.assertFalse(core.same_subnet("192.168.0.5", "192.168.1.5", "24"))

    def test_same_subnet_version_mismatch(self):
        self.assertTrue(raises(core.same_subnet, "1.2.3.4", "::1", "24"))

    def test_same_subnet_invalid_mask(self):
        self.assertTrue(raises(core.same_subnet, "1.2.3.4", "5.6.7.8", "abc"))


class ValidationTests(unittest.TestCase):
    def test_validate_ip(self):
        self.assertTrue(core.validate_ip("192.168.0.1"))
        self.assertTrue(core.validate_ip("::1"))
        self.assertTrue(raises(core.validate_ip, "192.168.0.256"))

    def test_validate_mask(self):
        self.assertTrue(core.validate_mask("255.255.255.0"))
        self.assertTrue(core.validate_mask("24"))
        self.assertTrue(raises(core.validate_mask, "255.0.255.0"))
        self.assertTrue(raises(core.validate_mask, "banana"))


class ConversionTests(unittest.TestCase):
    def test_cidr_round_trip(self):
        self.assertEqual(core.wildcard_mask("255.255.255.0"), "0.0.0.255")
        self.assertEqual(core.wildcard_mask("8"), "0.255.255.255")

    def test_public_private(self):
        self.assertEqual(core.public_or_private("8.8.8.8"), "public")
        self.assertEqual(core.public_or_private("192.168.0.1"), "private")
        self.assertEqual(core.public_or_private("fd00::1"), "private")
        # note: 2001:db8::/32 is documentation range, counted private here
        self.assertEqual(core.public_or_private("2001:4860:4860::8888"), "public")

    def test_ip_to_binary(self):
        binary, hexed = core.ip_to_binary("192.168.0.1")
        self.assertEqual(binary, "11000000101010000000000000000001")
        self.assertEqual(hexed, "c0a80001")

    def test_binary_to_ip_from_binary(self):
        self.assertEqual(core.binary_to_ip("11000000101010000000000000000001"),
                         "192.168.0.1")

    def test_binary_to_ip_from_hex(self):
        self.assertEqual(core.binary_to_ip("c0a80001"), "192.168.0.1")

    def test_binary_to_ip_rejects_bad_length(self):
        self.assertTrue(raises(core.binary_to_ip, "11000000"))

    def test_binary_to_ip_rejects_garbage(self):
        self.assertTrue(raises(core.binary_to_ip, "zzzz"))

    def test_unicast_semantics(self):
        self.assertTrue(core.is_unicast("192.168.0.1"))   # private unicast
        self.assertTrue(core.is_unicast("8.8.8.8"))
        self.assertFalse(core.is_unicast("224.0.0.1"))    # multicast
        self.assertFalse(core.is_unicast("0.0.0.0"))      # unspecified


class SizingTests(unittest.TestCase):
    def test_subnet_by_count(self):
        self.assertEqual(core.subnet_by_count("192.168.0.0/24", 4),
                         "192.168.0.0/26")
        self.assertEqual(core.subnet_by_count("192.168.0.0/24", 1),
                         "192.168.0.0/24")

    def test_subnet_by_count_too_many(self):
        self.assertTrue(raises(core.subnet_by_count, "192.168.0.0/24", 2**40))

    def test_subnet_by_count_invalid(self):
        self.assertTrue(raises(core.subnet_by_count, "192.168.0.0/24", 0))
        self.assertTrue(raises(core.subnet_by_count, "192.168.0.0/24", -5))
        self.assertTrue(raises(core.subnet_by_count, "192.168.0.0/24", "x"))

    def test_subnet_by_hosts(self):
        self.assertEqual(core.subnet_by_hosts("192.168.0.0/24", 6),
                         "192.168.0.0/29")  # 6 usable on a /29
        self.assertEqual(core.subnet_by_hosts("192.168.0.0/24", 1),
                         "192.168.0.0/30")

    def test_subnet_by_hosts_too_many(self):
        self.assertTrue(raises(core.subnet_by_hosts, "192.168.0.0/24", 2**40))

    def test_subnet_by_host_bits(self):
        self.assertEqual(core.subnet_by_host_bits("192.168.0.0", 10),
                         "192.168.0.0/22")
        self.assertEqual(core.subnet_by_host_bits("192.168.0.0", 8),
                         "192.168.0.0/24")

    def test_subnet_by_host_bits_range(self):
        self.assertTrue(raises(core.subnet_by_host_bits, "192.168.0.0", 31))
        self.assertTrue(raises(core.subnet_by_host_bits, "192.168.0.0", -1))

    def test_supernet_v4(self):
        self.assertEqual(core.supernet("192.168.0.0", "24"), "192.168.0.0/23")
        self.assertEqual(core.supernet("192.168.0.0", "255.255.255.0"),
                         "192.168.0.0/23")

    def test_supernet_v4_at_root(self):
        self.assertTrue(raises(core.supernet, "0.0.0.0", "0"))


class SupernetV6Tests(unittest.TestCase):
    def test_supernet_v6(self):
        self.assertEqual(core.v6_supernet("2001:db8::1", "48"), "2001:db8::/47")

    def test_supernet_v6_invalid_prefix(self):
        self.assertTrue(raises(core.v6_supernet, "2001:db8::1", "129"))

    def test_supernet_v6_invalid_address(self):
        self.assertTrue(raises(core.v6_supernet, "nope", "48"))


class IPv6Tests(unittest.TestCase):
    def test_v6_subnet_id(self):
        self.assertEqual(core.v6_subnet_id("2001:db8::1", "64"), "2001:db8::")

    def test_v6_subnet_id_invalid_prefix(self):
        self.assertTrue(raises(core.v6_subnet_id, "2001:db8::1", "129"))
        self.assertTrue(raises(core.v6_subnet_id, "2001:db8::1", "x"))

    def test_v6_subnet_id_invalid_address(self):
        self.assertTrue(raises(core.v6_subnet_id, "1.2.3.4", "64"))

    def test_v6_network_address(self):
        self.assertEqual(core.v6_network_address("2001:db8:1:2::f", "64"),
                         "2001:db8:1:2::")

    def test_v6_in_subnet(self):
        self.assertTrue(core.v6_in_subnet("2001:db8::10", "2001:db8::/64"))
        self.assertFalse(core.v6_in_subnet("2001:db9::10", "2001:db8::/64"))

    def test_random_ipv6_prefix_bounds(self):
        self.assertTrue(raises(core.random_ipv6, "129"))
        self.assertTrue(raises(core.random_ipv6, "-1"))
        self.assertTrue(raises(core.random_ipv6, "abc"))

    def test_random_ipv6_within_prefix(self):
        for _ in range(20):
            addr = core.parse_ip(core.random_ipv6("64"))
            self.assertTrue(addr in core.parse_network("::/64"))

    def test_v6_binary_round_trip(self):
        binary, hexed = core.v6_to_binary("2001:db8::1")
        self.assertEqual(hexed, "20010db8000000000000000000000001")
        self.assertEqual(core.binary_to_ipv6(hexed), "2001:db8::1")
        self.assertEqual(core.binary_to_ipv6(binary), "2001:db8::1")

    def test_binary_to_ipv6_bad_length(self):
        self.assertTrue(raises(core.binary_to_ipv6, "2001"))

    def test_unique_local(self):
        self.assertTrue(core.is_unique_local("fd00::1"))
        self.assertTrue(core.is_unique_local("fc00::1"))
        self.assertFalse(core.is_unique_local("2001:db8::1"))
        self.assertFalse(core.is_unique_local("fe80::1"))   # link-local
        self.assertFalse(core.is_unique_local("10.0.0.1"))  # v4 private


class RandomTests(unittest.TestCase):
    def test_random_ip_within_subnet(self):
        network = core.parse_network("192.168.1.0/24")
        for _ in range(20):
            addr = core.parse_ip(core.random_ip("192.168.1.0/24"))
            self.assertTrue(addr in network)
            self.assertNotIn(str(addr), ("192.168.1.0", "192.168.1.255"))

    def test_random_ip_single_host(self):
        self.assertEqual(core.random_ip("8.8.8.8/32"), "8.8.8.8")

    def test_random_ip_31(self):
        self.assertIn(core.random_ip("10.0.0.0/31"), ("10.0.0.0", "10.0.0.1"))

    def test_random_ip_rejects_v6(self):
        self.assertTrue(raises(core.random_ip, "2001:db8::/64"))

    def test_random_ip_rejects_garbage(self):
        self.assertTrue(raises(core.random_ip, "not a subnet"))

    def test_random_subnet_mask_is_random_without_input(self):
        seen = {core.random_subnet_mask()[0] for _ in range(60)}
        self.assertGreater(len(seen), 1)

    def test_random_subnet_mask_deterministic_with_cidr(self):
        self.assertEqual(core.random_subnet_mask(24), (24, "255.255.255.0"))
        self.assertEqual(core.random_subnet_mask("8"), (8, "255.0.0.0"))

    def test_random_subnet_mask_range(self):
        self.assertTrue(raises(core.random_subnet_mask, "33"))


if __name__ == "__main__":
    unittest.main()
