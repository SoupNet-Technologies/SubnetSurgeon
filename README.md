# Subnet Surgeon (SNT-SS)

Subnetting operations for IPv4 and IPv6, packaged as an importable core
with two front ends: a Tkinter GUI and a command-line tool. Pure
arithmetic on whatever you type in — nothing is scanned, no packets leave
the machine.

## Install

```sh
pip install .          # from a checkout
```

This installs two entry points:

- `sntss` — the GUI (needs a display; tkinter ships with Python on most
  platforms; on Debian/Ubuntu: `sudo apt install python3-tk`)
- `sntss-cli` — the command line

Python 3.10+; no third-party dependencies.

## CLI usage

```sh
sntss-cli subnet-id 192.168.0.77 255.255.255.0
sntss-cli ip-range 172.16.5.5 255.255.240.0
sntss-cli same-subnet 192.168.0.5 192.168.7.5 255.255.0.0
sntss-cli usable-hosts 10.0.0.0 31
sntss-cli random-mask
sntss-cli v6-subnet-id 2001:db8::1 64
```

Run `sntss-cli --help` for the full command list (32 subcommands). Any
invalid input prints `error: <reason>` to stderr and exits 2.

Wherever a mask is expected, both forms work: `255.255.255.0` or `24`.

## GUI usage

Launch with `sntss` (or `python -m sntss.gui` from a checkout). Pick an
operation from the tree on the left, fill the fields — each shows a
placeholder with the expected format — and hit Calculate. Results render
in a copyable pane; Copy Result puts them on the clipboard.

## Operations

**General** (IPv4 and IPv6 unless noted):

| Operation | Notes |
|---|---|
| Subnet ID | |
| Broadcast Address | IPv4 |
| Network Address | |
| IP Range | network .. broadcast |
| First / Last Usable IP | /31: both addresses (RFC 3021); /32: the address itself |
| Usable Hosts | /31 → 2, /32 → 1, else num_addresses − 2 |
| Default Gateway | first usable address |
| IP in Subnet? | |
| Two IPs Same Subnet? | takes IP1, IP2 and a mask |
| Public or Private | |
| Validate IP | |
| Validate Subnet Mask | dotted or CIDR; contiguous bits enforced |
| Unicast Check | not multicast/reserved/unspecified (private unicast counts) |

**IPv4:** Wildcard Mask, Subnet by Subnet Count, Subnet by Host Count,
Subnet by Host Bits, Supernet, Random IP in Subnet, Random Subnet Mask
(blank CIDR = truly random), IP ↔ Binary/Hex (both directions, both
representations accepted).

**IPv6:** Subnet ID, Prefix from Mask (`ffff:ffff:ffff::` style),
Network Address, In Subnet?, Supernet, Random IPv6, IP ↔ Binary/Hex,
Unique Local Check (`fc00::/7` only).

## Python API

Everything the front ends do is importable:

```python
from sntss import core

core.subnet_id("192.168.0.77", "255.255.255.0")   # '192.168.0.0'
core.same_subnet("192.168.0.5", "192.168.7.5", "24")  # True
core.v6_subnet_id("2001:db8::1", "64")            # '2001:db8::'
```

All functions take plain strings/ints and raise `ValueError` with a
readable message on bad input.

## Development

```sh
python -m unittest discover -s tests   # headless; GUI tests auto-skip without a display
```

See [SPEC.md](SPEC.md) for architecture notes and known limitations.

## License

MIT — see [LICENSE](LICENSE).
