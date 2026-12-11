"""#742: the appliance installer's Network step, in the TUI's look
(System › Network, system2.py; the install steps line, advanced.py)."""
import sys

sys.path.insert(0, sys.argv[1])
import gen  # noqa: E402
from gen import bar, header, pad, page, screen  # noqa: E402

gen.UPDATE = None
gen.VERSION = "v0.3.3"
STEPS = ["Keyboard", "Disk", "Administrator", "Network", "Confirm"]


def steps_line(n):
    parts = []
    for i, s in enumerate(STEPS):
        if i < n:
            parts.append("{g}✓{/} {d}" + s + "{/}")
        elif i == n:
            parts.append("{t}●{/} {b}" + s + "{/}")
        else:
            parts.append("{d}○ " + s + "{/}")
    return "    " + "  ".join(parts)


def rows(items, sel, top, shown, w=22):
    body = [f"    {{d}}⭡ {top} more{{/}}" if top else ""]
    out = []
    for i, (name, val) in enumerate(items[top:top + shown], top):
        plain = name.replace("{g}", "").replace("{/}", "")
        if i == sel:
            out.append(f"  {{s}}▸ {pad(plain, w)} {pad(val, 69 - w)}{{/}}")
        else:
            out.append(f"    {pad(name, w)} {{d}}{val}{{/}}")
        out.append("")
    body += out[:-1]
    rest = len(items) - top - shown
    body.append(f"    {{d}}⭣ {rest} more{{/}}" if rest > 0 else "")
    return body


def step(n, items, sel, help_text, b, top=0, shown=4, red=False):
    color = "{r}" if red else "{d}"
    body = [steps_line(n), "", header("Network: enp1s0 · 52:54:00:3a:1f:07")]
    body += rows(items, sel, top, shown) + [f"    {color}{help_text}{{/}}"]
    return screen(f"Install › {STEPS[n]}", body, b)


DHCP = [("(•) DHCP", "192.168.1.73/24 from your network"), ("( ) Fixed address", "you type it"),
        ("{g}[x]{/} DNS from DHCP", "192.168.1.1"), ("Time servers", "from DHCP, else AlmaLinux's pool"),
        ("Next", "to Confirm")]
FIXED = [("( ) DHCP", "address from your network"), ("(•) Fixed address", "you type it"),
         ("Address", "192.168.1.73/24"), ("Gateway", "192.168.1.1"),
         ("{g}[x]{/} DNS from DHCP", "192.168.1.1"), ("Time servers", "from DHCP, else AlmaLinux's pool"),
         ("Next", "to Confirm")]
TYPED = [("( ) DHCP", "address from your network"), ("(•) Fixed address", "you type it"),
         ("Address", "192.168.1.50/24"), ("Gateway", "10.0.0.1█"),
         ("[ ] DNS from DHCP", "using your own servers"), ("DNS servers", "192.168.1.1, 9.9.9.9"),
         ("Time servers", "ntp.lime.lab"), ("Next", "to Confirm")]


def confirm():
    items = [("Disk", "vda · 64 GB · QEMU HARDDISK · {r}erased{/}"), ("Administrator", "lime"),
             ("Network", "fixed 192.168.1.50/24 · gateway 192.168.1.1"),
             ("DNS servers", "192.168.1.1, 9.9.9.9"), ("Time servers", "ntp.lime.lab")]
    body = [steps_line(4), "", header("Ready to install")]
    for name, val in items:
        body += [f"    {pad(name, 22)} {{d}}{val}{{/}}"]
    body += ["", "    Type {b}erase vda{/} to start:  █"]
    return screen("Install › Confirm", body, bar("{k} Enter {/} Install", nav=False))


print(page("Appliance installer: a Network step (#742)",
           "The installer's screens in the appliance's own look. Reply per number: yes, or what to change.", [
    ("After Administrator: Network", "Opens on DHCP and shows what DHCP handed out, so you see it works before installing.",
     step(3, DHCP, 0, "The address your network's DHCP server hands out. Most networks.",
          bar("{k} Space {/} Choose  {k} Enter {/} Confirm"))),
    ("⭣ Space: Fixed address", "Address and Gateway appear, filled with what DHCP gave; the cursor goes to Address.",
     step(3, FIXED, 2, "The address and its network size, as 192.168.1.50/24.", bar("{k} Enter {/} Change"), top=1)),
    ("Typed, checked as typed", "Own DNS servers after unticking DNS from DHCP. A gateway off the address's network is said in red; Next refuses while it shows.",
     step(3, TYPED, 3, "✗ 10.0.0.1 is not in 192.168.1.0/24, the address's network.",
          bar("{k} Enter {/} Keep"), top=2, red=True)),
    ("Next: Confirm", "Lists the network and time servers (today: 'DHCP, a static address is set in Setup afterwards').",
     confirm()),
]))
