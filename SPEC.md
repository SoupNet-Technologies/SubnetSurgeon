# SPEC — SubnetSurgeon (SNT-SS)

## Purpose

Subnetting operations for IPv4 and IPv6 — subnet IDs, masks, broadcast
and network addresses, usable ranges, CIDR conversions, wildcard masks,
supernets, binary/hex conversions, validation and generators — delivered
through an importable core plus Tkinter GUI and CLI front ends. Pure
arithmetic on typed input; nothing is scanned and no packets leave the
machine.

## Quick facts

- Language: Python 3.10+, stdlib only (`ipaddress`, `tkinter`, `argparse`,
  `random`, `unittest`)
- Package: `sntss/` (`core.py`, `gui.py`, `cli.py`)
- Entry points: `sntss` (GUI), `sntss-cli` (CLI)
- Tests: `python -m unittest discover -s tests` (GUI widget smoke tests auto-skip
  without a display)
- Packaging: `pyproject.toml` (setuptools); `pip install .`

## Architecture

Three layers, strict direction of dependency (GUI/CLI → core; core knows
nothing about tkinter or argparse):

- **`sntss/core.py`** — every operation as a pure function over strings
  and ints. All invalid input raises `ValueError` with a human-readable
  message. Shared parsing helpers (`parse_ip`, `parse_network`,
  `mask_to_prefix`, `require_cidr`) normalize the many accepted forms
  (dotted mask, CIDR number, bare address). Usable-host semantics: /31
  counts both addresses (RFC 3021), /32 counts the address itself,
  otherwise network and broadcast are excluded. IPv6 masks
  (`ffff:ffff:ffff::`) are validated as left-contiguous one-bits because
  `ipaddress` rejects them as netmasks.
- **`sntss/cli.py`** — argparse with 32 subcommands mapping 1:1 onto the
  core. `error: <reason>` on stderr, exit code 2 on bad input; booleans
  print `yes`/`no`.
- **`sntss/gui.py`** — two-pane layout: a sidebar tree grouped
  General/IPv4/IPv6 (data-driven `OPERATIONS` table) and a form pane with
  placeholder entries, a copyable `tk.Text` result area and Copy/Clear
  buttons. No scrollable canvas is needed, so there is no global
  `bind_all("<MouseWheel>")` binding.

## Interfaces

GUI, CLI and Python API all share the same semantics. Wherever a mask is
expected, `255.255.255.0` and `24` are interchangeable. The binary
converters emit binary and hex and accept either back.

## Data & storage

None. Stateless; nothing is saved, nothing is read.

## Testing

Headless `unittest` suite under `tests/`:

- `test_core.py` — parsing, mask/prefix conversion (including
  non-contiguous rejection), /31 and /32 edges, membership checks, sizing
  math, v6 operations, binary/hex round-trips, random generators, error paths
- `test_cli.py` — in-process CLI runs: exit codes, stdout/stderr formatting
- `test_gui.py` — headless operation-dispatch tests; widget smoke tests
  (construct, select, run, error display) skip cleanly without a display

## Known limitations

- GUI requires tkinter and a display; there is no web or remote front end
- Public/private follows `ipaddress` semantics (documentation ranges like
  2001:db8::/32 count as private)
- The random generators are not cryptographically secure (`random` module)

## File map

```
sntss/__init__.py   package metadata, __version__
sntss/core.py       pure subnetting logic
sntss/cli.py        argparse front end (32 subcommands)
sntss/gui.py        tkinter front end (data-driven OPERATIONS table)
tests/test_core.py  headless core suite
tests/test_cli.py   CLI suite
tests/test_gui.py   headless adapter and display-guarded widget tests
pyproject.toml      packaging + entry points
README.md           user-facing docs
LICENSE             MIT
```
