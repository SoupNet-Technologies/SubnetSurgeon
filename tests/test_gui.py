"""Headless operation tests and display-guarded Tkinter smoke tests."""

import unittest
import tkinter as tk
from typing import Optional

from sntss import gui


class _TkAvailable:
    """Reuse a single Tk root across the GUI test case."""

    root: Optional[tk.Tk] = None
    available: Optional[bool] = None


def _root_or_none():
    if _TkAvailable.root is None and _TkAvailable.available is None:
        try:
            _TkAvailable.root = tk.Tk()
            _TkAvailable.root.withdraw()
            _TkAvailable.available = True
        except tk.TclError:
            _TkAvailable.available = False
    return _TkAvailable.root if _TkAvailable.available else None


class GuiOperationTests(unittest.TestCase):
    """The operation adapters do not need a Tk window."""

    def test_all_core_functions_reachable(self):
        # each operation's lambda must be callable with its own field keys
        for op in gui.OPERATIONS:
            fn, fields = op[3], op[2]
            sample = {key: {"ip": "192.168.0.1", "mask": "24", "subnet": "10.0.0.0/8",
                            "ip1": "192.168.0.1", "ip2": "192.168.0.2",
                            "count": "4", "host_bits": "10", "cidr": "24",
                            "text": "c0a80001", "prefix": "64"}.get(key, "")
                      for key, _p, _ph in fields}
            try:
                fn(sample)
            except ValueError:
                pass  # validation errors are fine; no crashes allowed

    def test_subnet_by_host_bits_submits_the_form_values(self):
        _, _, fields, calculate, _ = next(
            op for op in gui.OPERATIONS if op[0] == "Subnet by Host Bits"
        )
        values = dict(zip((key for key, _, _ in fields), ("192.168.1.0", "3")))
        self.assertEqual(calculate(values), "192.168.1.0/29")


@unittest.skipUnless(_root_or_none(), "no display available for tkinter")
class GuiSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = _TkAvailable.root

    def setUp(self):
        self.app = gui.SNTSSApp(self.root)

    def tearDown(self):
        for child in self.root.winfo_children():
            child.destroy()

    def test_operations_table_size(self):
        self.assertEqual(len(gui.OPERATIONS), 32)

    def test_select_operation_builds_fields(self):
        self.app._show_form(gui.OPERATIONS[0])  # Subnet ID
        self.assertEqual(self.app.title_var.get(), "Subnet ID")
        self.assertEqual(len(self.app.field_rows), 2)

    def test_run_valid_operation(self):
        self.app._show_form(gui.OPERATIONS[0])
        for key, entry in self.app.field_rows:
            entry._empty = False  # pylint: disable=protected-access
            entry.delete(0, "end")
            entry.insert(0, {"ip": "192.168.0.77", "mask": "255.255.255.0"}[key])
        self.app._run()
        self.assertIn("192.168.0.0", self.app.result.get("1.0", "end"))

    def test_run_invalid_operation_shows_error(self):
        self.app._show_form(gui.OPERATIONS[0])
        for _key, entry in self.app.field_rows:
            entry._empty = False  # pylint: disable=protected-access
            entry.delete(0, "end")
            entry.insert(0, "garbage")
        self.app._run()
        self.assertIn("Error:", self.app.result.get("1.0", "end"))

    def test_yesno_formatter(self):
        self.assertEqual(gui._yesno(True), "Yes")
        self.assertEqual(gui._yesno(False), "No")

    def test_placeholder_entry_value(self):
        entry = gui.PlaceholderEntry(self.root, "e.g. 192.168.0.1")
        entry._focus_in()  # placeholder cleared
        entry.insert(0, "10.0.0.1")
        self.assertEqual(entry.value(), "10.0.0.1")
        entry._focus_in()
        entry.delete(0, "end")
        entry._focus_out(None)
        self.assertEqual(entry.value(), "")  # placeholder is not a value


if __name__ == "__main__":
    unittest.main()
