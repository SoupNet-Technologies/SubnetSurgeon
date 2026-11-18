"""SNT-SS subnetting core.

Every operation is a pure function over plain values (str / int / bool /
tuple). No tkinter anywhere: the GUI and CLI are thin front ends on top of
this module, and every function is testable headlessly.

Conventions
-----------
- Inputs are strings exactly as a user would type them (``192.168.0.1``,
  ``255.255.255.0``, ``24``, ``2001:db8::1``); helper arguments accept the
  same forms.
- All functions raise :class:`ValueError` with a human-readable message on
  invalid input. Callers should catch ValueError and display it.
- Masks are accepted either as dotted quads (``255.255.255.0``) or as CIDR
  prefix strings (``24``), anywhere a mask is expected.
- "Usable host" semantics: /31 counts both addresses (RFC 3021), /32 counts
  the address itself, everything else excludes network and broadcast.
"""

from __future__ import annotations

import ipaddress
import random
from ipaddress import (IPv4Address, IPv4Network, IPv6Address,
                       IPv6Network)

__all__ = [
    "IPV4_BITS", "IPV6_BITS",
    "parse_network", "parse_ip", "mask_to_prefix", "prefix_to_mask",
    "require_cidr",
    # IPv4/general operations
    "subnet_id", "broadcast_address", "network_address", "ip_range",
    "first_usable", "last_usable", "usable_hosts", "default_gateway",
    "in_subnet", "same_subnet", "public_or_private", "validate_ip",
    "validate_mask", "wildcard_mask", "supernet",
    "subnet_by_count", "subnet_by_hosts", "subnet_by_host_bits",
    "random_ip", "random_subnet_mask", "ip_to_binary", "binary_to_ip",
    "is_unicast",
    # IPv6 operations
    "v6_subnet_id", "v6_prefix_from_mask", "v6_network_address",
    "v6_in_subnet", "v6_supernet", "random_ipv6", "v6_to_binary",
    "binary_to_ipv6", "is_unique_local",
]

IPV4_BITS = 32
IPV6_BITS = 128


# --------------------------------------------------------------------------
# parsing helpers
# --------------------------------------------------------------------------

def parse_ip(text: str) -> IPv4Address | IPv6Address:
    """Parse an IPv4 or IPv6 address. Raises ValueError."""
    return ipaddress.ip_address(str(text).strip())


def parse_network(text: str, *, strict: bool = False) -> IPv4Network | IPv6Network:
    """Parse ``addr``, ``addr/prefix`` or ``addr/mask`` into a network."""
    return ipaddress.ip_network(str(text).strip(), strict=strict)


def mask_to_prefix(mask: str, version: int = 4) -> int:
    """Subnet mask (dotted quad or prefix string) -> prefix length."""
    mask = str(mask).strip()
    total = version_bits(version)
    try:
        prefix = int(mask)
    except ValueError:
        pass
    else:
        if not 0 <= prefix <= total:
            raise ValueError(f"Subnet mask must be between 0 and {total}.")
        return prefix
    if version == 4:
        network = ipaddress.IPv4Network(f"0.0.0.0/{mask}", strict=True)
        return network.prefixlen
    # ipaddress does not accept ffff:ffff:: as an IPv6 netmask, so parse it
    # as an address and verify the one-bits are left-contiguous.
    addr = ipaddress.IPv6Address(mask)
    value = int(addr)
    ones = value.bit_count()
    expected = ((1 << ones) - 1) << (128 - ones)
    if value != expected:
        raise ValueError(f"{mask!r} is not a valid contiguous subnet mask.")
    return ones


def prefix_to_mask(prefix: int, version: int = 4) -> str:
    """Prefix length -> subnet mask string (dotted quad for IPv4)."""
    if version == 4:
        return str(ipaddress.IPv4Network(f"0.0.0.0/{int(prefix)}").netmask)
    return str(ipaddress.IPv6Network(f"::/{int(prefix)}").netmask)


def require_cidr(text: str | int, max_bits: int = IPV4_BITS, *, label: str = "CIDR") -> int:
    """Parse a strict integer prefix length in ``[0, max_bits]``."""
    try:
        cidr = int(str(text).strip())
    except ValueError:
        raise ValueError(f"{label} must be a valid integer.") from None
    if not 0 <= cidr <= max_bits:
        raise ValueError(f"{label} must be between 0 and {max_bits}.")
    return cidr


def _network_from(ip: str, mask: str | None, version: int) -> IPv4Network | IPv6Network:
    """Build a network from an address plus an optional mask/CIDR."""
    ip = str(ip).strip()
    cls = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
    addr = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    addr(ip)  # validate the address on its own for a clear error
    if mask is None or str(mask).strip() == "":
        return cls(f"{ip}/{max_bits_cls(cls)}", strict=False)
    mask = str(mask).strip()
    try:  # bare CIDR number
        prefix = int(mask)
        if not 0 <= prefix <= version_bits(version):
            raise ValueError(
                f"Subnet mask must be between 0 and {version_bits(version)}.")
    except ValueError:
        pass  # not a bare number; treat as a dotted-quad / v6 mask below
    else:
        return cls(f"{ip}/{prefix}", strict=False)
    return cls(f"{ip}/{mask}", strict=False)


def version_bits(version: int) -> int:
    return IPV4_BITS if version == 4 else IPV6_BITS


def max_bits_cls(cls) -> int:
    return IPV4_BITS if cls is ipaddress.IPv4Network else IPV6_BITS


# --------------------------------------------------------------------------
# general / IPv4 operations
# --------------------------------------------------------------------------

def subnet_id(ip: str, mask: str) -> str:
    """Subnet (network) ID for an address within a subnet."""
    return str(_network_from(ip, mask, 4).network_address)


def broadcast_address(ip: str, mask: str) -> str:
    return str(_network_from(ip, mask, 4).broadcast_address)


def network_address(ip: str, mask: str) -> str:
    return str(_network_from(ip, mask, 4).network_address)


def ip_range(ip: str, mask: str) -> tuple[str, str]:
    """First and last address of the subnet (network .. broadcast)."""
    network = _network_from(ip, mask, 4)
    return str(network.network_address), str(network.broadcast_address)


def _usable_bounds(network: IPv4Network | IPv6Network) -> tuple[int, int] | None:
    """(first_usable_int, last_usable_int) or None for an empty range."""
    first = int(network.network_address)
    last = int(network.broadcast_address)
    prefix = network.prefixlen
    total = network.max_prefixlen
    if prefix == total:          # host route: the address itself
        return first, last
    if prefix == total - 1:      # point-to-point: both addresses (RFC 3021)
        return first, last
    return first + 1, last - 1


def first_usable(ip: str, mask: str) -> str:
    network = _network_from(ip, mask, 4)
    bounds = _usable_bounds(network)
    return str(ipaddress.IPv4Address(bounds[0]))


def last_usable(ip: str, mask: str) -> str:
    network = _network_from(ip, mask, 4)
    bounds = _usable_bounds(network)
    return str(ipaddress.IPv4Address(bounds[1]))


def usable_hosts(ip: str, mask: str) -> int:
    """Number of usable host addresses, with /31 and /32 special-cased."""
    network = _network_from(ip, mask, 4)
    prefix = network.prefixlen
    if prefix == 32:
        return 1
    if prefix == 31:
        return 2
    return network.num_addresses - 2


def default_gateway(ip: str, mask: str) -> str:
    """Convention: the first usable address of the subnet."""
    return first_usable(ip, mask)


def in_subnet(ip: str, subnet: str) -> bool:
    """Membership test; accepts ``addr``, ``addr/prefix`` or ``addr/mask``."""
    address: IPv4Address | IPv6Address = parse_ip(ip)
    network: IPv4Network | IPv6Network = parse_network(subnet)
    if address.version != network.version:
        raise ValueError("IP address and subnet are different IP versions.")
    return address in network


def same_subnet(ip1: str, ip2: str, mask: str) -> bool:
    """True when both addresses fall in the same subnet under ``mask``."""
    a1: IPv4Address | IPv6Address = parse_ip(ip1)
    a2: IPv4Address | IPv6Address = parse_ip(ip2)
    if a1.version != a2.version:
        raise ValueError("The two IP addresses are different IP versions.")
    prefix = mask_to_prefix(mask, a1.version)
    cls = ipaddress.IPv4Network if a1.version == 4 else ipaddress.IPv6Network
    cls(f"{'0.0.0.0' if a1.version == 4 else '::'}/{prefix}")  # validate mask
    net1 = ipaddress.ip_network(f"{a1}/{prefix}", strict=False)
    net2 = ipaddress.ip_network(f"{a2}/{prefix}", strict=False)
    return net1.network_address == net2.network_address


def public_or_private(ip: str) -> str:
    """``private`` or ``public`` for v4 and v6 alike."""
    address = parse_ip(ip)
    return "private" if address.is_private else "public"


def validate_ip(ip: str) -> bool:
    parse_ip(ip)
    return True


def validate_mask(mask: str, version: int = 4) -> bool:
    """Valid dotted-quad or CIDR mask with contiguous 1-bits."""
    mask_to_prefix(mask, version)
    return True


def wildcard_mask(mask: str) -> str:
    """Inverse mask, e.g. 255.255.255.0 -> 0.0.0.255."""
    prefix = mask_to_prefix(mask, 4)
    hostmask = ipaddress.IPv4Network(f"0.0.0.0/{prefix}").hostmask
    return str(hostmask)


def supernet(ip: str, mask: str, *, version: int = 4, prefix: str | None = None) -> str:
    """The one-larger network containing this one."""
    if version == 4:
        network = _network_from(ip, mask, 4)
    else:
        cidr = require_cidr(prefix or mask, IPV6_BITS, label="IPv6 prefix length")
        ipaddress.IPv6Address(str(ip).strip())
        network = ipaddress.IPv6Network(f"{str(ip).strip()}/{cidr}", strict=False)
    if network.prefixlen == 0:
        raise ValueError("Network is already the entire address space.")
    return str(network.supernet())


def subnet_by_count(ip: str, count: int) -> str:
    """Prefix required to carve ``count`` subnets out of this network."""
    try:
        count = int(count)
    except (TypeError, ValueError):
        raise ValueError("Number of subnets must be a valid integer.") from None
    if count <= 0:
        raise ValueError("Number of subnets must be a positive integer.")
    network = parse_network(str(ip).strip(), strict=False)
    bits = (count - 1).bit_length()
    new_prefix = network.prefixlen + bits
    if new_prefix > network.max_prefixlen:
        raise ValueError("Too many subnets required for the given address space.")
    return f"{network.network_address}/{new_prefix}"


def subnet_by_hosts(ip: str, count: int) -> str:
    """Prefix sized so that ``count`` hosts fit."""
    try:
        count = int(count)
    except (TypeError, ValueError):
        raise ValueError("Number of hosts must be a valid integer.") from None
    if count <= 0:
        raise ValueError("Number of hosts must be a positive integer.")
    network = parse_network(str(ip).strip(), strict=False)
    needed = count + 2  # room for the network and broadcast addresses
    host_bits = max(needed - 1, 0).bit_length()
    new_prefix = network.max_prefixlen - host_bits
    if new_prefix < network.prefixlen:
        raise ValueError("Too many hosts required for the given address space.")
    return f"{network.network_address}/{new_prefix}"


def subnet_by_host_bits(ip: str, host_bits: int) -> str:
    """Prefix derived directly from a host-bit count."""
    try:
        host_bits = int(host_bits)
    except (TypeError, ValueError):
        raise ValueError("Number of host bits must be a valid integer.") from None
    network = parse_network(str(ip).strip(), strict=False)
    total = network.max_prefixlen
    if not 0 <= host_bits <= total - 2:
        raise ValueError(
            f"Number of host bits must be between 0 and {total - 2}.")
    return f"{network.network_address}/{total - host_bits}"


def random_ip(subnet: str) -> str:
    """Uniform random usable address inside a subnet."""
    network = parse_network(subnet, strict=False)
    if network.version != 4:
        raise ValueError("Input must be an IPv4 subnet (e.g. 192.168.1.0/24).")
    bounds = _usable_bounds(network)
    if bounds is None:
        raise ValueError("No usable host addresses in this subnet.")
    first, last = bounds
    return str(ipaddress.IPv4Address(random.randint(first, last)))


def random_subnet_mask(cidr: int | str | None = None) -> tuple[int, str]:
    """Random valid mask. With ``cidr`` given, deterministic for that prefix."""
    if cidr is None or str(cidr).strip() == "":
        cidr = random.randint(0, IPV4_BITS)
    cidr = require_cidr(cidr, IPV4_BITS, label="CIDR")
    return cidr, prefix_to_mask(cidr, 4)


def ip_to_binary(ip: str) -> tuple[str, str]:
    """(binary string, hex string) for an IPv4 or IPv6 address."""
    address = parse_ip(ip)
    return bin(int(address))[2:].zfill(address.max_prefixlen), address.packed.hex()


def binary_to_ip(text: str) -> str:
    """Address from a binary (``11000000...``) or hex (``c0a80001``) string."""
    text = str(text).strip().replace(" ", "")
    if text and set(text) <= {"0", "1"}:
        if len(text) % 8:
            raise ValueError("Binary string length must be a multiple of 8 bits.")
        data = bytes(int(text[i:i + 8], 2) for i in range(0, len(text), 8))
    else:
        try:
            data = bytes.fromhex(text)
        except ValueError:
            raise ValueError("Input must be a binary or hex string.") from None
    try:
        return str(ipaddress.ip_address(data))
    except ValueError:
        raise ValueError("String does not decode to a valid IP address.") from None


def is_unicast(ip: str) -> bool:
    """True unless multicast, reserved or unspecified (v4 and v6)."""
    address = parse_ip(ip)
    return not (address.is_multicast or address.is_reserved or address.is_unspecified)


# --------------------------------------------------------------------------
# IPv6 operations
# --------------------------------------------------------------------------

def v6_subnet_id(ip: str, prefix: str) -> str:
    cidr = require_cidr(prefix, IPV6_BITS, label="IPv6 prefix length")
    ipaddress.IPv6Address(str(ip).strip())
    network = ipaddress.IPv6Network(f"{str(ip).strip()}/{cidr}", strict=False)
    return str(network.network_address)


def v6_prefix_from_mask(mask: str) -> int:
    """Prefix length from an IPv6 ``ffff:ffff:ffff::``-style mask."""
    return mask_to_prefix(mask, 6)


def v6_network_address(ip: str, prefix: str) -> str:
    cidr = require_cidr(prefix, IPV6_BITS, label="IPv6 prefix length")
    ipaddress.IPv6Address(str(ip).strip())
    network = ipaddress.IPv6Network(f"{str(ip).strip()}/{cidr}", strict=False)
    return str(network.network_address)


def v6_in_subnet(ip: str, subnet: str) -> bool:
    address = ipaddress.IPv6Address(str(ip).strip())
    network = ipaddress.IPv6Network(str(subnet).strip(), strict=False)
    return address in network


def v6_supernet(ip: str, prefix: str) -> str:
    return supernet(ip, prefix, version=6, prefix=prefix)


def random_ipv6(prefix: str | int | None = None) -> str:
    """Random IPv6 address; whole range is usable (no broadcast concept)."""
    if prefix is None or str(prefix).strip() == "":
        prefix = random.randint(0, IPV6_BITS)
    cidr = require_cidr(prefix, IPV6_BITS, label="IPv6 prefix length")
    network = ipaddress.IPv6Network(f"::/{cidr}", strict=False)
    offset = random.randint(0, network.num_addresses - 1)
    return str(ipaddress.IPv6Address(int(network.network_address) + offset))


def v6_to_binary(ip: str) -> tuple[str, str]:
    address = ipaddress.IPv6Address(str(ip).strip())
    return bin(int(address))[2:].zfill(128), address.packed.hex()


def binary_to_ipv6(text: str) -> str:
    text = str(text).strip().replace(" ", "")
    if text and set(text) <= {"0", "1"}:
        if len(text) % 8:
            raise ValueError("Binary string length must be a multiple of 8 bits.")
        data = bytes(int(text[i:i + 8], 2) for i in range(0, len(text), 8))
    else:
        try:
            data = bytes.fromhex(text)
        except ValueError:
            raise ValueError("Input must be a binary or hex string.") from None
    if len(data) != 16:
        raise ValueError("IPv6 addresses are 128 bits (16 bytes) long.")
    return str(ipaddress.IPv6Address(data))


def is_unique_local(ip: str) -> bool:
    """True only for IPv6 addresses in fc00::/7."""
    address = parse_ip(ip)
    return address.version == 6 and address in ipaddress.IPv6Network("fc00::/7")
