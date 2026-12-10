"""#744 Decision 1 (Decision #743): Quick install asks no certificate
question, and Finished shows the console certificate's SHA-256 instead of a
root key file."""
import sys

sys.path.insert(0, sys.argv[1])
import gen  # noqa: E402
from gen import bar, checkbar, header, pad, page, screen  # noqa: E402

gen.UPDATE = None
gen.VERSION = "v0.3.3"
HOST = "openvibes-va"
ROWS = [("Host name", "openvibes-va.lime.lab", "The name agents and browsers use."),
        ("Other names", "none", "More names agents may use, comma-separated."),
        ("Install", "everything else uses the defaults", "Starts the install; it asks for your password once.")]


def quick(sel):
    body = [header("Quick install: only what OpenVIBES cannot know"), ""]
    for i, (name, val, _) in enumerate(ROWS):
        if i == sel:
            plain = name.replace("{g}", "").replace("{/}", "")
            body.append(f"  {{s}}▸ {pad(plain, 22)} {pad(val, 47)}{{/}}")
        else:
            body.append(f"    {pad(name, 22)} {{d}}{val}{{/}}")
        body.append("")
    body[-1] = "    {d}" + ROWS[sel][2] + "{/}"
    return screen(f"{HOST} · Install › Quick install", body,
                  bar("{k} Enter {/} " + ("Install" if sel == 2 else "Change")))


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

print(page("#744 Decision 1: the install asks no certificate question (Decision #743)",
           "Reply per number: yes, or what to change.", [
    ("Enter on Quick install", "Root key file is gone: the internal CA is made without asking, its key stays on the appliance.", quick(0)),
    ("⭣ once: Other names", "Its own addresses no longer need typing here: the certificate always covers them (#745).", quick(1)),
    ("⭣ to Install", "Host name and Other names, then Install; no agent on the platform (Decision #750).", quick(2)),
    ("After the install: Finished", "The console certificate's SHA-256 replaces the root key file, to check the browser's warning against. No warning: your company's certificate, or a proxy in front; both are pointed to, not asked.", finished),
]))
