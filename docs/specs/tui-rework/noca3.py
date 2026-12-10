"""#744 Decision 3 (Decision #743): Certificates says which settings are
for agents; Replace the agent CA with the root key kept on this host."""
import contextlib
import io
import sys

sys.path.insert(0, sys.argv[1])
with contextlib.redirect_stdout(io.StringIO()):
    import certs2
    import maint2b
import gen  # noqa: E402
from gen import ask, bar, header, menu, page, screen  # noqa: E402

gen.VERSION = "v0.3.3"
WHERE = "openvibes-va · Maintenance › Certificates"
INFO = [("Agent certificates", "{g}renewed automatically{/} · next 2026-12-24"),
        ("Agent names", "openvibes-va.lime.lab, 10.0.0.229"),
        ("Agent CA", "signed by the OpenVIBES root · until 2028-10-24"),
        ("Web certificate", "self-signed · until 2027-01-09")]
AFTER = INFO[:3] + [("Previous agent CA", "{d}trusted until 2027-01-09, as agents move over{/}")] + INFO[3:]
ACTS = [("Agent names", "add or remove a name agents use"),
        ("Replace the agent CA", "a new one, signed here"),
        ("Web certificate", "use your own")]
KEPT = [("Root key", "{g}✓{/} kept on this host"),
        ("Replace", "a new agent CA, signed here")]
STEPS = ["Making the new agent CA", "Trusting the old and the new one",
         "Issuing the server certificates", "Restarting the services"]
DONE = "Replaced · agents move over in 30 days (11 s)"


def certs(info, sel, b):
    return screen(WHERE, [header("Certificates"), ""] + certs2.info(info) + [""] + menu(ACTS, sel, 26), b)


def replace(sel, b):
    body = [header("Replace the agent CA"), "",
            "    {d}Nothing changes until Replace.{/}", ""] + menu(KEPT, sel, 26)
    return screen(WHERE + " › Replace", body, b)


flow = [
    ("Maintenance › Certificates", "Every agent row and action says agent; the browser's says Web certificate.",
     certs(INFO, 0, bar("{k} Enter {/} Agent names"))),
    ("⭣ to Replace the agent CA", "Needs no key file.",
     certs(INFO, 1, bar("{k} Enter {/} Replace the agent CA"))),
    ("Enter: Replace", "The root key is kept on this host: nothing to pick.",
     replace(1, bar("{k} Enter {/} Replace"))),
    ("Enter: the question", "As before.",
     replace(1, ask("Replace it?", "agents keep working"))),
    ("Done", "No key to put away.",
     maint2b.steps(WHERE + " › Replace", "Replacing the agent CA", STEPS, 0, "", DONE)),
    ("Esc: Certificates", "The previous agent CA stays trusted while agents move over.",
     certs(AFTER, 1, bar("{k} Enter {/} Replace the agent CA"))),
]
out = page("#744 Decision 3: Certificates says what is for agents; Replace with the kept root key",
           "Reply per number: yes, or what to change.", flow)
print('<!DOCTYPE html><html><head><meta charset="utf-8"><title>#744 Decision 3</title></head>'
      '<body style="background:#161b22;color:#c9d1d9;font-family:sans-serif;margin:24px">')
print(out)
print("</body></html>")
