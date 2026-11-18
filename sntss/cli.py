"""Command-line front end: one subcommand per core operation.

Usage examples::

    sntss-cli subnet-id 192.168.0.77 255.255.255.0
    sntss-cli same-subnet 192.168.0.5 192.168.7.5 255.255.0.0
    sntss-cli random-mask
    sntss-cli v6-subnet-id 2001:db8::1 64
"""

from __future__ import annotations

import argparse
import sys

from . import core
from . import __version__


def _range_out(values: tuple[str, str]) -> str:
    return f"{values[0]} - {values[1]}"


def _binary_out(values: tuple[str, str]) -> str:
    return f"binary {values[0]}\nhex    {values[1]}"


def _mask_out(values: tuple[int, str]) -> str:
    return f"CIDR  /{values[0]}\nmask  {values[1]}"


# name -> (function, argument spec [(dest, metavar)], output formatter)
COMMANDS: dict[str, tuple] = {
    "subnet-id": (core.subnet_id, [("ip", "IP"), ("mask", "MASK")], None),
    "broadcast": (core.broadcast_address, [("ip", "IP"), ("mask", "MASK")], None),
    "network": (core.network_address, [("ip", "IP"), ("mask", "MASK")], None),
    "ip-range": (core.ip_range, [("ip", "IP"), ("mask", "MASK")], _range_out),
    "first-usable": (core.first_usable, [("ip", "IP"), ("mask", "MASK")], None),
    "last-usable": (core.last_usable, [("ip", "IP"), ("mask", "MASK")], None),
    "usable-hosts": (core.usable_hosts, [("ip", "IP"), ("mask", "MASK")], None),
    "gateway": (core.default_gateway, [("ip", "IP"), ("mask", "MASK")], None),
    "in-subnet": (core.in_subnet, [("ip", "IP"), ("subnet", "SUBNET")], None),
    "same-subnet": (core.same_subnet,
                    [("ip1", "IP1"), ("ip2", "IP2"), ("mask", "MASK")], None),
    "public-private": (core.public_or_private, [("ip", "IP")], None),
    "validate-ip": (core.validate_ip, [("ip", "IP")], None),
    "validate-mask": (core.validate_mask, [("mask", "MASK")], None),
    "wildcard": (core.wildcard_mask, [("mask", "MASK")], None),
    "supernet": (core.supernet, [("ip", "IP"), ("mask", "MASK")], None),
    "subnets": (core.subnet_by_count, [("ip", "IP"), ("count", "COUNT")], None),
    "hosts": (core.subnet_by_hosts, [("ip", "IP"), ("count", "COUNT")], None),
    "host-bits": (core.subnet_by_host_bits, [("ip", "IP"), ("bits", "BITS")], None),
    "random-ip": (core.random_ip, [("subnet", "SUBNET")], None),
    "random-mask": (core.random_subnet_mask, [("cidr", "CIDR", "?")], _mask_out),
    "ip-binary": (core.ip_to_binary, [("ip", "IP")], _binary_out),
    "binary-ip": (core.binary_to_ip, [("text", "BINARY_OR_HEX")], None),
    "unicast": (core.is_unicast, [("ip", "IP")], None),
    "v6-subnet-id": (core.v6_subnet_id, [("ip", "IP6"), ("prefix", "PREFIX")], None),
    "v6-prefix": (core.v6_prefix_from_mask, [("mask", "MASK6")], None),
    "v6-network": (core.v6_network_address,
                   [("ip", "IP6"), ("prefix", "PREFIX")], None),
    "v6-in-subnet": (core.v6_in_subnet,
                     [("ip", "IP6"), ("subnet", "SUBNET6")], None),
    "v6-supernet": (core.v6_supernet, [("ip", "IP6"), ("prefix", "PREFIX")], None),
    "v6-random": (core.random_ipv6, [("prefix", "PREFIX", "?")], None),
    "v6-binary": (core.v6_to_binary, [("ip", "IP6")], _binary_out),
    "v6-address": (core.binary_to_ipv6, [("text", "BINARY_OR_HEX")], None),
    "unique-local": (core.is_unique_local, [("ip", "IP")], None),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sntss-cli",
        description="SNT-SS subnetting operations on the command line.")
    parser.add_argument("--version", action="version",
                        version=f"sntss-cli {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name, (fn, arg_spec, _fmt) in COMMANDS.items():
        sub = subparsers.add_parser(name, help=fn.__doc__.strip().splitlines()[0]
                                    if fn.__doc__ else name)
        for spec in arg_spec:
            dest, metavar, *rest = spec
            sub.add_argument(dest, metavar=metavar,
                             nargs="?" if rest and rest[0] == "?" else None)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = vars(parser.parse_args(argv))
    name = args.pop("command")
    fn, _spec, fmt = COMMANDS[name]
    try:
        result = fn(*args.values())
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if result is True:
        result = "yes"
    elif result is False:
        result = "no"
    print(f"{name}: {fmt(result) if fmt else result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
