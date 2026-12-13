import sys

sys.path.insert(0, sys.argv[1])
from gen import ask, bar, header, menu, page, screen  # noqa: E402

# #782 decision 2: the Accounts pages.
H = "openvibes-va"
T = f"{H} · Accounts"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGk3…Qx9 lime@laptop"


def box(lines):
    return (["  {d}┌{/}" + "{d}─{/}" * 70 + "{d}┐{/}"]
            + ["  {d}│{/} " + l + " " * (68 - len(l)) + " {d}│{/}" for l in lines]
            + ["  {d}└{/}" + "{d}─{/}" * 70 + "{d}┘{/}"])


AC = [("lime", "administrator · password and 1 key"), ("anna", "administrator · 1 key"),
      ("nas-backup", "upload · 1 key"), ("Add an account", "administrator or upload"),
      ("SSH sign-in", "keys, and lime's password")]
accounts = screen(T, [header("Accounts"), ""] + menu(AC, 0, 16), bar("{k} Enter {/} Open"))

LIME = [("Key", "ed25519 · lime@laptop · added 3 Dec"), ("Password", "set · change it"),
        ("Add a key", "paste one, or generate one")]
lime = screen(f"{T} › lime", [header("lime · administrator"), ""] + menu(LIME, 0, 16) + [
    "", "    {d}You are signed in as lime: it cannot be removed here.{/}"],
    bar("{k} Enter {/} Remove this key"))

NAS = [("Key", "ed25519 · nas@nas01 · added 10 Dec"), ("Add a key", "paste one, or generate one"),
       ("Remove the account", "")]
nas = screen(f"{T} › nas-backup", [header("nas-backup · upload"), ""] + menu(NAS, 2, 20) + [
    "", "    {d}SFTP only, into the upload folder: no shell, no reading, no listing.{/}"],
    ask("Remove nas-backup?", "its keys go with it", yes=False))

KIND = [("Administrator", "signs in to this menu over SSH"),
        ("Upload", "SFTP only: drops files into the upload folder")]
kind = screen(f"{T} › Add an account", [header("Add an account"), ""] + menu(KIND, 1, 16),
              bar("{k} Enter {/} Next"))

name = screen(f"{T} › Add an account", [header("Add an account · upload"), "",
    "    Name      nas-backup█", "",
    "    {d}Lower-case letters, digits and -. No password: keys only.{/}"],
    bar("{k} Enter {/} Next", "{k} Esc {/} Cancel", nav=False))

HOW = [("Paste a public key", "from the computer that signs in"),
       ("Generate a key pair", "the private key is shown once, to copy")]
how = screen(f"{T} › Add an account", [header("nas-backup · first key"), ""] + menu(HOW, 0, 22),
             bar("{k} Enter {/} Choose"))

paste = screen(f"{T} › Add an account", [header("nas-backup · paste a public key"), ""] + box(
    [KEY.replace("lime@laptop", "nas@nas01"), ""]) + ["", "    {g}✓{/} ed25519 · nas@nas01"],
    bar("{k} Enter {/} Add the account", "{k} Esc {/} Cancel", nav=False))

gen_ = screen(f"{T} › Add an account", [header("nas-backup · private key"), ""] + box([
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2",
    "QyNTUxOQAAACBpN0p2c3VtY2tzZXJ2ZXJrZXlleGFtcGxlb25seQAAAJgx7Yq0Me2K",
    "AAtzc2gtZWQyNTUxOQAAACBpN0p2c3VtY2tzZXJ2ZXJrZXlleGFtcGxlb25seQAAAE",
    "-----END OPENSSH PRIVATE KEY-----"]) + ["",
    "    {y}▲ Shown once. Copy it into a file on the computer that signs in.{/}",
    "    {d}Only the public key stays on the appliance.{/}"],
    bar("{k} Enter {/} I have copied it", "", nav=False))

print(page("#782 decision 2: the Accounts pages",
           "New accounts get keys only, never a password. Reply per number: yes, or what to change.", [
    ("Accounts", "As approved in decision 1.", accounts),
    ("Enter on lime", "Keys and, for accounts that have one, the password. Enter on a key asks before removing it.", lime),
    ("An upload account, Remove", "Asks first. The last administrator cannot be removed.", nas),
    ("Add an account: the kind", "Upload accounts all share the one upload folder.", kind),
    ("The name", "No password field.", name),
    ("The first key", "Paste one, or let the appliance make one.", how),
    ("Paste a public key", "Checked as you paste; the account exists once Enter is pressed.", paste),
    ("Or: generate a key pair", "Then the account exists. Esc does not leave until confirmed.", gen_),
]))
