"""#790: the appliance installer's progress screen after `erase` (console 8),
in place of Anaconda's own output. The console's spinner (theme.rs)."""
import sys

sys.path.insert(0, sys.argv[1])
import gen  # noqa: E402
from gen import bar, header, page, screen  # noqa: E402

gen.UPDATE = None
gen.VERSION = "v0.3.3"
ASKED = ["Keyboard", "Disk", "Administrator", "Network", "Confirm"]
STEPS = [("Disk", "vda · 64 GB"), ("Packages", "512"), ("Bootloader", ""),
         ("Settings", "accounts, network, firewall"), ("Restart", "remove the USB stick")]
SPIN = "▒▓█░"  # the bar; a row cycles one cell (░▒▓█)


def asked():
    return "    " + "  ".join("{g}✓{/} {d}" + s + "{/}" for s in ASKED)


def progress(at, detail="", failed=None):
    body = [asked(), "", header("Installing"), ""]
    for i, (name, value) in enumerate(STEPS):
        if failed is not None and i == failed:
            body.append(f"    {{r}}✗{{/}} {{b}}{name:<12}{{/}} {{r}}{detail}{{/}}")
        elif i < at:
            body.append(f"    {{g}}✓{{/}} {name:<12} {{d}}{value}{{/}}")
        elif i == at:
            body.append(f"    {{t}}▓{{/}} {{b}}{name:<12}{{/}} {{d}}{detail or value}{{/}}")
        else:
            body.append(f"    {{d}}• {name}{{/}}")
    body.append("")
    if failed is not None:
        body.append("    {r}The install stopped. Nothing else is written.{/}")
        b = bar("{k} Enter {/} Installer's details", "", nav=False)
    else:
        name = STEPS[at][0]
        b = bar("{t}" + SPIN + "{/} " + f"Step {at + 1} of {len(STEPS)}: {name}", "", nav=False)
    return screen("Install › Installing", body, b)


print(page("Appliance installer: progress after erase (#790)",
           "Console 8 stays on OpenVIBES' screen until the restart. Reply per number: yes, or what to change.", [
    ("erase vda, Enter", "The asked steps ticked; the install's own steps under them.",
     progress(0, "partitions and file systems")),
    ("Packages", "Counted as Anaconda installs them.", progress(1, "214 of 512 · openvibes-console")),
    ("Last step", "Anaconda restarts the machine itself; the screen stays until then.",
     progress(4, "remove the USB stick · restarting")),
    ("A step fails", "Red, one line. Enter switches to Anaconda's screen with the whole error.",
     progress(2, "grub2-install failed", failed=2)),
]))
