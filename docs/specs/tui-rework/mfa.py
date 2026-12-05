"""#691: the admin tool's Console sign-in when password sign-in is off."""
import sys

sys.path.insert(0, sys.argv[1])
import gen  # noqa: E402
from gen import ask, bar, header, menu, page, screen  # noqa: E402

gen.UPDATE = None
gen.VERSION = "v0.3.2"
T = "openvibes-va · Maintenance › Console sign-in"
NOTE = "    {d}For when nobody can sign in to the console any more.{/}"


def signin(sel, rows, b, foot):
    return screen(T, [header("Console sign-in"), "", NOTE, ""] + menu(rows, sel, 28) + ["", foot], b)


OFF = [("Reset the admin password", "a new password, shown once"),
       ("Single sign-on", "{g}on{/} · OpenID Connect, id.lime.lab"),
       ("Password sign-in", "{y}off{/} · single sign-on only"),
       ("Two-step sign-in", "the admin: app and 1 key")]
ON = [OFF[0], OFF[1], ("Password sign-in", "{g}on{/} · usernames and passwords too"), OFF[3]]

print(page("Admin tool: Console sign-in with password sign-in off (#691)", "Over SSH or at the console.", [
    ("Maintenance › Console sign-in, password sign-in off",
     "Single sign-on broke and passwords are off: this turns them on again.",
     signin(2, OFF, bar("{k} Enter {/} Turn password sign-in on"),
            "    {d}Single sign-on only: the local admin cannot sign in with its password.{/}")),
    ("Enter: the question", "Starts on Yes: it only lets more in.",
     signin(2, OFF, ask("Turn password sign-in on again?", "the local admin can sign in", yes=True),
            "    {d}Single sign-on only: the local admin cannot sign in with its password.{/}")),
    ("Done", "Audited as settings.changed; the console takes passwords at once.",
     signin(2, ON, bar("{k} Enter {/} Open"),
            "    {g}✓{/} {d}Password sign-in is on. Sign in as admin, then fix single sign-on.{/}")),
    ("⭣: Two-step sign-in", "For a locked-out admin: removes the admin's second step (asks first, starts on No).",
     signin(3, ON, ask("Reset the admin's two-step sign-in?", "app, keys and recovery codes go", yes=False),
            "    {d}The admin sets a new one up at the next sign-in when it is required.{/}")),
]))
