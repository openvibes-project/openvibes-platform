import contextlib
import io
import sys

sys.path.insert(0, sys.argv[1])
with contextlib.redirect_stdout(io.StringIO()):
    import certs4b as c
from gen import bar, header, menu, page, screen  # noqa: E402

# #781: "From a file" reaches only the SFTP upload folder.
T = "limebox · Install › Certificate"
HOW = [("Paste it", "PEM text: ours first, then the CAs above it"),
       ("From the upload folder", "a .pem, or a .p12 / .pfx, uploaded over SFTP")]
how = screen(T, [header("Add the certificate"), ""] + menu(HOW, 1, 26), bar("{k} Enter {/} Choose a file"))

FILES = [("openvibes.pfx", "4 KB · uploaded 14:02"), ("lime-chain.pem", "6 KB · uploaded 13:58")]
files = screen(T, [header("Choose an uploaded file"), ""] + menu(FILES, 0, 26) + [
    "", "    {d}Deleted from the folder once used.{/}"],
    bar("{k} Enter {/} Use this file", "{k} Esc {/} Cancel", nav=False))

empty_off = screen(T, [header("Choose an uploaded file"), "",
    "    {y}No files uploaded yet.{/}", "",
    "    Upload over SFTP: turn on Appliance settings › Offline updates."],
    bar("", "{k} Esc {/} Back", nav=False))

empty_on = screen(T, [header("Choose an uploaded file"), "",
    "    {y}No files uploaded yet.{/}", "",
    "    Upload over SFTP: openvibes-drop @ 192.168.1.50, port 22."],
    bar("{k} r {/} Look again", "{k} Esc {/} Back", nav=False))

done = c.certstep(c.BOTH, 5, "From openvibes.pfx · deleted from the upload folder.",
                  bar("{k} Enter {/} Next"), top=1)

print(page("#781: From a file reaches only the upload folder",
           "Reply per number: yes, or what to change.", [
    ("Add the certificate", "Renamed from 'From a file on this host'.", how),
    ("Enter: the folder's files", "Only certificate and key files; no folders, no '..'.", files),
    ("Nothing uploaded, drop off", "Says where to turn it on.", empty_off),
    ("Nothing uploaded, drop on", "Says where to upload.", empty_on),
    ("After Use it (.pfx opened)", "The file is gone from the folder.", done),
]))
