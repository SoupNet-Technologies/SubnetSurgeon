"""Tkinter front end for SNT-SS.

The window is a two-pane layout: an operation tree on the left (grouped
General / IPv4 / IPv6) and a form pane on the right with a selectable,
copyable result area. All math lives in :mod:`sntss.core`; this module
only collects input, formats output and reports errors.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from sntss import core
from sntss import __version__

IP_EXAMPLE = "e.g. 192.168.0.1"
MASK_EXAMPLE = "e.g. 255.255.255.0 or 24"


def _yesno(value: bool) -> str:
    return "Yes" if value else "No"


def _pair(label1: str, label2: str):
    return lambda v: f"{label1}  {v[0]}\n{label2}  {v[1]}"


# label, group, [(key, prompt, placeholder)], callable(fields) -> result, formatter
OPERATIONS = [
    ("Subnet ID", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.subnet_id(**f), None),
    ("Broadcast Address", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.broadcast_address(**f), None),
    ("Network Address", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.network_address(**f), None),
    ("IP Range", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.ip_range(**f), _pair("first", "last ")),
    ("First Usable IP", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.first_usable(**f), None),
    ("Last Usable IP", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.last_usable(**f), None),
    ("Usable Hosts", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.usable_hosts(**f), None),
    ("Default Gateway", "General",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.default_gateway(**f), None),
    ("IP in Subnet?", "General",
     [("ip", "IP address", IP_EXAMPLE), ("subnet", "Subnet", "e.g. 192.168.0.0/24")],
     lambda f: core.in_subnet(**f), _yesno),
    ("Two IPs Same Subnet?", "General",
     [("ip1", "IP address 1", IP_EXAMPLE), ("ip2", "IP address 2", IP_EXAMPLE),
      ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.same_subnet(**f), _yesno),
    ("Public or Private", "General",
     [("ip", "IP address", IP_EXAMPLE)],
     lambda f: core.public_or_private(**f), None),
    ("Validate IP", "General",
     [("ip", "IP address", IP_EXAMPLE)],
     lambda f: "valid" if core.validate_ip(**f) else "invalid", None),
    ("Validate Subnet Mask", "General",
     [("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: "valid" if core.validate_mask(**f) else "invalid", None),
    ("Wildcard Mask", "IPv4",
     [("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.wildcard_mask(**f), None),
    ("Subnet by Subnet Count", "IPv4",
     [("ip", "IP address", IP_EXAMPLE), ("count", "Number of subnets", "e.g. 4")],
     lambda f: core.subnet_by_count(**f), None),
    ("Subnet by Host Count", "IPv4",
     [("ip", "IP address", IP_EXAMPLE), ("count", "Number of hosts", "e.g. 25")],
     lambda f: core.subnet_by_hosts(**f), None),
    ("Subnet by Host Bits", "IPv4",
     [("ip", "IP address", IP_EXAMPLE), ("host_bits", "Host bits", "e.g. 10")],
     lambda f: core.subnet_by_host_bits(**f), None),
    ("Supernet", "IPv4",
     [("ip", "IP address", IP_EXAMPLE), ("mask", "Subnet mask", MASK_EXAMPLE)],
     lambda f: core.supernet(**f), None),
    ("Random IP in Subnet", "IPv4",
     [("subnet", "Subnet", "e.g. 192.168.1.0/24")],
     lambda f: core.random_ip(**f), None),
    ("Random Subnet Mask", "IPv4",
     [("cidr", "CIDR (blank = random)", "e.g. 24, or leave empty")],
     lambda f: core.random_subnet_mask(f["cidr"] or None),
     _pair("CIDR ", "mask")),
    ("IP to Binary / Hex", "IPv4",
     [("ip", "IP address", IP_EXAMPLE)],
     lambda f: core.ip_to_binary(**f), _pair("binary", "hex   ")),
    ("Binary / Hex to IP", "IPv4",
     [("text", "Binary or hex string", "e.g. c0a80001")],
     lambda f: core.binary_to_ip(**f), None),
    ("Unicast Check", "General",
     [("ip", "IP address", IP_EXAMPLE)],
     lambda f: core.is_unicast(**f), _yesno),
    ("IPv6 Subnet ID", "IPv6",
     [("ip", "IPv6 address", "e.g. 2001:db8::1"), ("prefix", "Prefix length", "e.g. 64")],
     lambda f: core.v6_subnet_id(**f), None),
    ("IPv6 Prefix from Mask", "IPv6",
     [("mask", "IPv6 mask", "e.g. ffff:ffff:ffff::")],
     lambda f: core.v6_prefix_from_mask(**f), None),
    ("IPv6 Network Address", "IPv6",
     [("ip", "IPv6 address", "e.g. 2001:db8::1"), ("prefix", "Prefix length", "e.g. 64")],
     lambda f: core.v6_network_address(**f), None),
    ("IPv6 in Subnet?", "IPv6",
     [("ip", "IPv6 address", "e.g. 2001:db8::10"),
      ("subnet", "Subnet", "e.g. 2001:db8::/64")],
     lambda f: core.v6_in_subnet(**f), _yesno),
    ("IPv6 Supernet", "IPv6",
     [("ip", "IPv6 address", "e.g. 2001:db8::1"), ("prefix", "Prefix length", "e.g. 48")],
     lambda f: core.v6_supernet(**f), None),
    ("Random IPv6", "IPv6",
     [("prefix", "Prefix length", "e.g. 64")],
     lambda f: core.random_ipv6(**f), None),
    ("IPv6 to Binary / Hex", "IPv6",
     [("ip", "IPv6 address", "e.g. 2001:db8::1")],
     lambda f: core.v6_to_binary(**f), _pair("binary", "hex   ")),
    ("Binary / Hex to IPv6", "IPv6",
     [("text", "Binary or hex string", "e.g. 20010db8::1 (hex)")],
     lambda f: core.binary_to_ipv6(**f), None),
    ("Unique Local Check", "IPv6",
     [("ip", "IP address", "e.g. fd00::1")],
     lambda f: core.is_unique_local(**f), _yesno),
]


class Tooltip:
    """Hover tooltip without the classic +0+0 flash."""

    def __init__(self, widget: tk.Widget, text: str):
        self.widget = widget
        self.text = text
        self._tip: tk.Toplevel | None = None
        self._after_id: str | None = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _event):
        self._cancel()
        self._after_id = self.widget.after(600, self._show)

    def _show(self):
        if self._tip or not self.text:
            return
        x = self.widget.winfo_rootx() + 12
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self._tip = tk.Toplevel(self.widget)
        self._tip.wm_overrideredirect(True)
        self._tip.wm_geometry(f"+{x}+{y}")
        tk.Label(self._tip, text=self.text, background="#1e1e2e",
                 foreground="#f5f5f5", relief="solid", borderwidth=1,
                 wraplength=220, padx=6, pady=3, justify="left").pack()
        self._tip.lift()

    def _hide(self, _event=None):
        self._cancel()
        if self._tip:
            self._tip.destroy()
            self._tip = None

    def _cancel(self):
        if self._after_id:
            self.widget.after_cancel(self._after_id)
            self._after_id = None


class PlaceholderEntry(ttk.Entry):
    """Entry that shows grayed placeholder text until edited."""

    def __init__(self, master, placeholder: str):
        super().__init__(master, width=32)
        self.placeholder = placeholder
        self._empty = True
        self.bind("<FocusIn>", self._focus_in, add="+")
        self.bind("<FocusOut>", self._focus_out, add="+")
        self._render()

    def _render(self):
        if self._empty:
            self.configure(foreground="gray")
            self.delete(0, tk.END)
            self.insert(0, self.placeholder)
        else:
            self.configure(foreground="black")

    def _focus_in(self, _event=None):
        if self._empty:
            self._empty = False
            self.delete(0, tk.END)
            self.configure(foreground="black")

    def _focus_out(self, _event=None):
        if not self.get():
            self._empty = True
            self._render()

    def value(self) -> str:
        text = self.get()
        return "" if self._empty else text.strip()


class SNTSSApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(f"SoupNet Technologies Subnet Surgeon {__version__}")
        root.geometry("820x560")
        root.minsize(720, 480)

        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=26)

        root.columnconfigure(0, weight=0)
        root.columnconfigure(1, weight=1)
        root.rowconfigure(0, weight=1)

        # ---- left: operation tree -------------------------------------
        tree_frame = ttk.Frame(root, padding=(8, 8, 4, 8))
        tree_frame.grid(row=0, column=0, sticky="nsw")
        self.tree = ttk.Treeview(tree_frame, show="tree", selectmode="browse",
                                 height=24)
        self.tree.pack(side="left", fill="both", expand=True)
        groups: dict[str, str] = {}
        for label, group, *_ in OPERATIONS:
            if group not in groups:
                groups[group] = self.tree.insert("", "end", text=group, open=True)
            self.tree.insert(groups[group], "end", text=label)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        # ---- right: form pane ------------------------------------------
        self.form = ttk.Frame(root, padding=(8, 8, 12, 12))
        self.form.grid(row=0, column=1, sticky="nsew")
        self.form.columnconfigure(1, weight=1)

        self.title_var = tk.StringVar(value="Select an operation")
        ttk.Label(self.form, textvariable=self.title_var,
                  font=("Helvetica", 13, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))

        self.field_rows: list[tuple[str, PlaceholderEntry]] = []
        self.run_button = ttk.Button(self.form, text="Calculate",
                                     command=self._run)
        self.result = tk.Text(self.form, height=10, wrap="word", relief="flat",
                              background="#f6f6fa", padx=8, pady=6)
        self.result.grid(row=2, column=0, columnspan=2, sticky="nsew", pady=(12, 6))
        self.result.configure(state="disabled")
        self.form.rowconfigure(2, weight=1)

        buttons = ttk.Frame(self.form)
        buttons.grid(row=3, column=0, columnspan=2, sticky="w")
        ttk.Button(buttons, text="Copy Result",
                   command=self._copy).pack(side="left", padx=(0, 6))
        ttk.Button(buttons, text="Clear", command=self._clear).pack(side="left")

        self._current: tuple | None = None
        self.root.protocol("WM_DELETE_WINDOW", root.destroy)

    # ------------------------------------------------------------------
    def _on_select(self, _event=None):
        item = self.tree.selection()
        if not item:
            return
        label = self.tree.item(item[0], "text")
        for op in OPERATIONS:
            if op[0] == label:
                self._show_form(op)
                return

    def _show_form(self, op: tuple):
        _label, _group, fields, _fn, _fmt = op
        self._current = op
        self.title_var.set(op[0])
        for row, (_key, entry) in enumerate(self.field_rows):
            entry.destroy()
        self.field_rows = []
        for index, (_key, prompt, placeholder) in enumerate(fields):
            row = 1 + index
            ttk.Label(self.form, text=f"{prompt}:").grid(
                row=row, column=0, sticky="w", pady=4, padx=(0, 8))
            entry = PlaceholderEntry(self.form, placeholder)
            entry.grid(row=row, column=1, sticky="w", pady=4)
            Tooltip(entry, placeholder)
            entry.bind("<Return>", lambda _e: self._run())
            self.field_rows.append((_key, entry))
        self.run_button.grid(row=1 + len(fields), column=0, columnspan=2,
                             sticky="w", pady=(10, 0))
        self._clear_result()

    def _collect(self) -> dict[str, str]:
        return {key: entry.value() for key, entry in self.field_rows}

    def _run(self):
        if not self._current:
            return
        label, _group, _fields, fn, fmt = self._current
        self._clear_result()
        try:
            result = fn(self._collect())
        except ValueError as exc:
            self._write(f"Error: {exc}")
            return
        text = fmt(result) if fmt else result
        self._write(f"{label}: {text}")

    def _copy(self):
        text = self.result.get("1.0", "end-1c")
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def _clear(self):
        for _key, entry in self.field_rows:
            entry._empty = True  # pylint: disable=protected-access
            entry._render()      # pylint: disable=protected-access
        self._clear_result()

    def _clear_result(self):
        self.result.configure(state="normal")
        self.result.delete("1.0", "end")
        self.result.configure(state="disabled")

    def _write(self, text: str):
        self.result.configure(state="normal")
        self.result.insert("1.0", text)
        self.result.configure(state="disabled")


def main() -> None:
    root = tk.Tk()
    SNTSSApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
