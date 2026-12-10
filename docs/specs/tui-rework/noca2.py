"""#744 Decision 2 (Decision #743): Choose what to install has no
Certificates step (and no Optional step, Decision #750)."""
import contextlib
import io
import sys

sys.path.insert(0, sys.argv[1])
with contextlib.redirect_stdout(io.StringIO()):
    import advanced as adv
    import install
import gen  # noqa: E402
from gen import bar, header, page, screen  # noqa: E402

gen.UPDATE = None
gen.VERSION = "v0.3.3"
HOST = "openvibes-va"
adv.STEPS[:] = ["Names", "Ports", "Review"]
for mod in (adv, install):
    mod.screen = lambda title, *a, **k: gen.screen(title.replace("limebox", HOST), *a, **k)


def step(n, items, sel, help_text, b, top=0, shown=4):
    return adv.step(n, items, sel, help_text, b, top, shown)


NAMES = [("Host name", "openvibes-va.lime.lab"), ("Other names", "none"), ("Next", "ports")]
PORTS = [("Console", "443"), ("Agent connections", "18423"), ("Rule distribution", "18424"),
         ("Network devices", "514/udp"), ("SSH", "22"), ("Next", "review")]
REVIEW = [("Names", "openvibes-va.lime.lab"), ("Ports", "443, 18423, 18424, 514/udp"),
          ("Install", "asks for your password once")]

FP = ["3A:7F:C2:19:5B:E0:84:D6:11:9C:2E:F7:40:A8:63:BD",
      "52:0E:9A:C4:7D:36:F1:28:B5:6C:E3:0A:97:4F:D2:81"]
finished = screen(f"{HOST} · Install", [
    header("OpenVIBES is installed"), "",
    "    Open the console    {b}https://openvibes-va.lime.lab{/}",
    "    Sign in as          {b}admin{/}",
    "    Password            {b}Tz4m-W8qH-n2cR-7kLp{/}   {y}shown only now: write it down{/}", "",
    f"    Certificate SHA-256 {{b}}{FP[0]}{{/}}",
    f"                        {{b}}{FP[1]}{{/}}", "",
    "    {d}Next: sign in, set your own password, then add hosts under Enrollment.{/}",
], bar("{k} Enter {/} Continue to Home", "", nav=False))

with contextlib.redirect_stdout(io.StringIO()):
    welcome = install.welcome(0)
flow = [
    ("Start: Welcome", "Choose what to install is highlighted.", welcome),
    ("Enter: step 1 of 3, Names", "No Optional step before it.",
     step(0, NAMES, 0, "The name agents and browsers use.", bar("{k} Enter {/} Change"))),
    ("⭣⭣ to Next, Enter: step 2, Ports", "No Certificates step before it.",
     step(1, PORTS, 0, "Enter to type another port.", bar("{k} Enter {/} Change"))),
    ("⭣ to Next, Enter: step 3, Review", "Names, Ports, Install.",
     step(2, REVIEW, 2, "Starts the install; it asks for your password once.", bar("{k} Enter {/} Install"))),
    ("Finished", "As in Decision 1.", finished),
]
out = page("#744 Decision 2: Choose what to install, three steps (Decisions #743, #750)",
           "Reply per number: yes, or what to change.", flow)
print(out.replace("components, names, ports", "names, ports"))
