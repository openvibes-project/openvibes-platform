# TUI rework: approved by the user (2026-10-10)

1. Single menu, logo at the top, entries open the thing you want. First
   install shows the installation menu; afterwards the simple menu.
2. Home menu = Take B: figlet logo + "limebox · v0.2.8"; one status line
   ("● All 8 services running   ▲ Certificate expires in 21 days");
   entries Status / Settings / Agents / Maintenance / Quit, each with a
   short description to the right; footer "↑↓ choose   Enter open   q quit".
3. Every screen below the menu keeps the big logo at the top, with the
   screen's name where the host/version sits ("Style 1"). Esc goes back
   one level.
4. Bottom row = "Bar 1": a boxed bar of keys shown as buttons
   ("[Enter] Open ingest  [r] Restart  [s] Stop  [l] Logs   [Esc] Back  [?]"),
   contextual to the selected item; Esc Back and ? Help always at the
   right. User: the bottom row must be clearer and more responsive than
   today.
5. Service screen (Status › ingest): state line (running · ready · since ·
   starts at boot) + one line of what it does; recent log, newest at the
   bottom; bar [r] Restart [s] Stop [b] Don't start at boot [l] Full log
   [Esc] Back. Confirmations replace the bar ("Restart ingest? Agents
   reconnect within a minute. [y] Yes [n] No"); progress and result show
   in the bar (spinner "Restarting ingest…", then "✓ ingest restarted and
   ready (4 s)"). Approved ("yes this is better").
6. New logo = "A: Block letters" (figlet ANSI Shadow style, six rows):
   OPEN in white, VIBES in teal #36b9e0; the screen title / host line
   under it. ("A all the way")
7. Status list rows are uniform: name, state, ready, since. No per-service
   notes ("1 device" removed: "it should be obvious from an admin
   perspective ... that things should be there"). Details live on the
   service's own screen.
8. No "start at boot" switch anywhere (user: disabling would break the
   application). Setup enables, Repair re-enables; a service disabled for
   boot is a Status problem with Enter fix.
9. Service actions are on Status in the bar while a service is
   highlighted (Enter Open, r Restart, s Stop); the service screen only
   shows the service (clear "Service: ingest" header, state, log,
   l Full log). Stop stays in the bar with its warning ("Stop ingest? Agents keep their findings until it runs."); a stopped service is a red problem on Status with Enter Start. Approved with the scroll screens.
10. "↑↓ Move" is the first button in the bar on every screen (user:
    "standard on all the pages"); left out only while the bar asks a
    question or a value is being edited.
11. Lists scroll naturally, one row per step (user): "↑ N more" above and "↓ N more" below count with every move, so you see how far you are; they are dim hints, not selectable rows. Every list.
12. One frame for every screen (user: "the gaps ain't the same"): logo,
    host/title line, exactly one empty line, then content. Everything
    (headers, menus, lists, help) starts at the logo's left edge; the
    highlight marker ▸ sits two columns left of it. Menus (choices of
    where to go: Home, Settings) have one empty line between entries;
    data lists (services, settings, log lines) are compact, one per line.
    Screen header "━━ Name ━━━━" in teal is the first content line where
    a screen has one.
13. Every list everywhere has one empty line between entries (user: step 4
    and 5 gaps differed); longer lists scroll with the counts. Replaces
    the menu/data-list distinction in 12.
14. Settings split (user agreed): the TUI keeps only what is needed when
    the console is down or unreachable — ports and listen addresses
    (console, agent ports, netlog), web address and certificates, database
    connection, console sign-in recovery (reset admin password). Feeds,
    proxy, intervals, NVD key, enrichment, agent limits/timeouts/retention,
    distribution limits, network-device tuning and the assistant move to
    the console's admin pages. The TUI's Settings entry goes; what remains
    lives under Maintenance (Ports and addresses, Certificates, Database).
    Home menu becomes Status / Agents / Maintenance / Quit.
15. Scroll hints ("↑ N more" / "↓ N more") sit inside the one-line gap
    above the first and below the last visible entry, so every gap is
    exactly one line with or without a hint.
16. The line under the logo on every screen: where you are on the left
    (host · screen › subscreen), the version on the right, plus
    "▲ 0.2.9 available" in yellow when an update exists (user).
17. Appliance (VA, future, user): AlmaLinux or Rocky. A regular user who
    SSHes in lands on Home (the TUI is the login experience). The TUI must
    be able to update the underlying OS (dnf). OS updates are on EVERY
    install, not only the appliance (user). Maintenance › Operating system:
    version, last check, updates (security in yellow), kernel = restart
    needed; u Update everything (asks first), c Check again; progress
    survives leaving the screen; done → r Restart now / l Later.
18. Actions are entries on the screen, chosen with ↑↓ and Enter, not
    letter keys the user must press (user: "should not have to press u,
    use arrows instead"). The bar names what Enter does on the highlighted
    entry.
19. OS screen with action entries (Update everything / Check again) approved.
20. Replaces 9 (user: the choices box under a service is "horrible"):
    Enter on a service in Status opens "Service: ingest" — state line, then
    the actions as entries (Restart, Stop, Full log; ↑↓ + Enter, the bar
    names what Enter does), then the latest log lines. Log lines stay
    compact (text, not a list). Questions in the bar have Yes / No buttons
    chosen with ←→ and Enter (y/n still work, not shown). Approved.
21. First install Welcome (user): "Choose what to install" first;
    "Quick install" second, its description saying what it does
    ("everything, with default names and ports"; user: describe what it
    does, not who it is for) — the user sees it as suited to homelabs ("not for
    real environments; it works for homelabs only"), then Quit.
22. Checkboxes are selected with Space; the bar on a checkbox row says
    "Space Select" (user). Enter opens, edits or starts.
23. Quick install opens "Quick install: only what OpenVIBES cannot know":
    Host name (filled in), Other names, Root key file, then Install
    (everything else default). Help line explains the highlighted entry.
    Approved.
24. Quick install also has "[x] Agent on this host — watch this host too",
    ticked by default (user: some people want no agent on the console
    server; not the default). Space selects.
    Approved.
25. The core is always installed and never offered as a choice (user):
    console, agent connections, vulnerabilities, rule distribution,
    own-rule signing, baseline rules. Advanced install step 1 is
    "Optional": [x] Agent on this host (default on), [ ] Assistant
    (default off), Next. Steps: Optional, Names, Certificates, Ports,
    Review.
26. Advanced install step 3, Certificates (user): default "(•) Your own
    CA — your CA signs an intermediate for OpenVIBES" (segmented,
    professional networks); second "( ) OpenVIBES makes one" (new root,
    key offline after). With your own CA the install pauses at the CA
    step: Show the request (plain text to copy, also saved as a file),
    Signed certificate and Your CA's certificate (each: Paste it — a paste
    box checked at once: what it is, who signed it, matches the request,
    valid until — or From a file on this host, browsed with the arrows),
    Continue the install. Approved.
27. With your own CA, the request, the paste and the checks all happen in
    step 3, before Install (user: seeing the install run before the CA
    steps is wrong). Review shows "your own CA · ✓ signed by …"; the
    install then runs start to finish without pausing.
    Whole advanced install flow (16 screens, tui-advanced-full3) approved.
28. Agents leave the TUI (user): the agent appears only at install ("Agent
    on this host"); handling agents — list, adding hosts, tokens, network
    devices — is the console's. Home: Status, Maintenance, Quit.
    Maintenance gains "Optional parts" (agent on this host, assistant) for
    changing them after install. Maintenance list of ten (Update OpenVIBES,
    Operating system, Repair, Optional parts, Ports and addresses,
    Certificates, Database, Console sign-in, Back up, Uninstall) approved.
29. Update OpenVIBES screen: version line + one line of what's new;
    [x] Back up first (default on), Update now, What's new; question in
    the bar; six progress steps; one result line. Repair: checks first,
    lists results (read-only report), Fix N problems / Check again.
    Backup file names are unique per update (user: today it complains the
    backup name already exists): ~/openvibes-<target version>-<date>-<time>.dump.
    Update + Repair mockups approved ("the mockup looks amazing").
30. Every question in the bar has one form (user: "make sure it says
    enter to confirm"): question + short detail on the left; on the right
    Yes / No buttons, ←→ and "Enter Confirm".
31. Every checkbox row's bar (user): "Space Select/deselect  Enter Confirm".
    Rules 30 and 31 are standard on all pages (user).
    Optional parts + Ports and addresses approved.
32. On one screen, information rows and entries share one value column.
33. Nothing the platform does automatically gets a button (user: "why
    should we even have the clean up option? That should happen
    automatically"). Database is a report: schema, size, data kept (set in
    the console), automatic nightly clean-up with last run and what it
    removed. Back up stays its own Maintenance entry.
34. Certificates (user): web and agent certificates are renewed
    automatically under OpenVIBES's intermediate (no Renew button, rule 33;
    Status warns only if a renewal fails). Entries: Names, Replace the
    intermediate. With your own CA, replacing uses the install flow (show
    the request, paste or pick the signed certificate, checked at once).
    With the OpenVIBES-made CA it needs the offline root key file.
    Superseded in part by 36; approved.
35. SAML sign-in is a console feature for the whole console, mapped to the
    platform's existing users, roles and permissions (user): its own spec.
    The TUI only gets a place under Console sign-in (single sign-on on/off,
    the local admin as break-glass).
36. Certificates must cover homelabs, normal companies and strict
    segmented networks (user: "huge aspirations"). Two questions:
    Agent certificates — (•) Your CA signs our request (default; key made
    here) / ( ) Import from your PKI (cert + key, or .p12 with password) /
    ( ) OpenVIBES makes its own CA. Web address certificate — (•) From the
    intermediate (renewed automatically) / ( ) Your own certificate (e.g.
    wildcard; you renew it; Status warns before expiry) / ( ) Automatic via
    ACME (Let's Encrypt, or step-ca/Vault/EJBCA inside; ACME server,
    e-mail, HTTP-01 or DNS-01). Maintenance › Certificates shows both parts
    and changes either. ACME explained to and kept by the user. Approved.
37. Every "Back up first" checkbox (Update, Uninstall) is off by default
    and then remembers the user's last choice; the help line says
    "Ticked because you backed up last time" or "Off unless you chose it
    last time"
    (user). Supersedes "default on" in 29. Back up: what is in it, a new
    file name every time, progress, result with size and "copy it off
    this host". Uninstall: (•) Keep the data / ( ) Remove everything
    (type the host name to confirm, ✓ when it matches; nothing left
    behind), Back up first, Uninstall with the standard question.
38. No backup location is shown or assumed by default (user: it differs
    per environment). Ticking Back up first (or opening Back up) asks for
    a folder: type it, or Tab to browse, checked as you type (exists,
    writable, free space). The chosen folder is remembered and shown next
    time; every backup gets its own file name inside it.
    Folder-choice backup flow approved (LGTM).
39. Keys look the same everywhere: shown as key buttons (as in the bar),
    arrows as one button "↑↓" / "←→", never spaced-out text (user).
40. Arrow keys are drawn ⭡⭣ and ⭠⭢, bold, in key buttons (user picked
    them in their own terminal: "⭡⭣ looks best"). Fallback: on the Linux
    text console (TERM=linux, e.g. the appliance's local screen) and any
    terminal without them, plain ↑↓ ←→.
41. General screens approved: Help (? anywhere: keys as buttons in two
    spaced columns + what keys do on the screen you came from); a failed
    step (red ✗, what failed, why, what to do, that nothing broke, Enter
    Try again); wrong password in the bar with tries left; q while work
    runs asks, the work carries on; Console sign-in (Reset the admin
    password; Single sign-on on/off, set up in the console; local admin is
    the break-glass account); a too-small window shows one sentence.
42. Both whole flows (Update OpenVIBES from Home and back; full advanced install) confirmed by the user.
43. Appliance only (in review): Home adds System and replaces Quit with
    Log out (the TUI is the SSH session). System: Network, Time (NTP,
    time zone), Login password, SSH, Restart, Shut down (standard
    question). Network holds the address (DHCP / fixed, filled from DHCP,
    gateway), DNS ([x] DNS from DHCP, or your own servers checked before
    Apply, search domain) and the host name, one screen (user).
    Appliance screens approved ("LGTM finally it looks like I want it"). Scroll hints stay inside the gap (rule 15).
44. Maintenance › Shell (user): second to last, before Uninstall; standard question, then the login password; a plain shell with one line "type exit to go back to the menu", logged; exit returns to Maintenance. On normal installs it opens the user's shell. Approved in context (SSH login → Log out).
45. Spec approved by the user (LGTM, #271 marked ready).
46. Uninstall and PostgreSQL (user, 2026-10-12): PostgreSQL is removed (with its data folder) when Setup installed it and nothing else uses it; it stays when it was there before OpenVIBES or holds another database, and on keep data. The uninstall screen states what will happen instead of "PostgreSQL stays installed; it may serve other programs".
47. The Uninstall question starts on No (user, 2026-10-12), for Keep the data and Remove everything alike: a stray Enter never starts a removal. Every other question keeps Yes highlighted.
48. Sub-project 2b screens (user, 2026-10-20, `maint2b.py`, all 25 approved: "Yes it looks good"): Maintenance after 2b has ten entries (Operating system comes in step 5); Optional parts asks the sudo password in the bar, runs a step list like Update (model download progress), one result line; removing the agent says its data goes too, its question starts on No, and the result says nothing of it is left; a port in use is said at once in red ("8080 is used by another program on this host: choose another") and Enter does nothing; moving agent connections repeats the consequence in the question and the result points to console › Enrollment for the new install line; Certificates shows today's truth (valid until … · N days left, names, intermediate signed by … · until …) with only Names as an action (automatic renewal and Replace the intermediate wait for step 4); Names lists the host name and each other name as entries (Enter edits, an empty name removes, Add a name adds, checked as typed in red), Apply issues new certificates; the console sign-in password shown is long enough for the console's rule (15+).
49. Settings files (the old configuration editor) stays on the Maintenance menu until the console's admin pages (step 6) exist (Claude's call, 2026-10-20, from principle "all functions survive"; the user did not answer the question). Removed in TUI step 6d (2026-10-29): the settings that moved are on the console's General page; the few that stay in files are listed in docs/components/openvibes-admin.md.
50. Correction (Claude, 2026-10-20): in maint2b.py #11 and #16 the generator had silently dropped the Yes/No buttons because the question was too long, against rule 30. The questions are shortened so the buttons show: "Remove the agent? its data goes too" (No first) and "Move agents to 18500? new install line". Every 2b question plus its detail fits in 40 columns.
51. The model download shows live progress ("1.2 of 2.7 GB"), as in maint2b.py #8 (user, 2026-10-20: "The model should show live progress as well").
52. Names are standardised to lowercase everywhere they are entered (user, 2026-10-20): the TUI lowercases as you type, and Setup/the CLI store the host name and other names in lowercase.
53. The 2b-1 help lines the mockups left open are approved as built (user, 2026-10-20: "The help texts are OK"): Agent connections "The port agents send their findings to."; Rule distribution "The port agents fetch their rules from."; Network devices "Network devices send their logs here; it is not changed on this page."; console-only Apply "The console's web address changes to https://…"; Host name "The name this host is known by."; an other name "A name or address agents and browsers may use." / while editing "Enter removes this name."; Names Apply after a rename or removal "Agents that use <old> stop connecting: they need the new install line."
54. Correction (user, 2026-10-23): in the bar's Yes / No buttons the brackets mark the chosen button (`[ Yes ]  No`), not the other one. Without colour the old form read as the opposite choice, so Remove everything could be confirmed while No seemed chosen (PR #306 lab walk).
55. Sub-project 4a (user, 2026-10-24, `certs4a.py`, "LGTM"): replacing the intermediate when OpenVIBES made the CA asks only the root key file kept offline (the install's file browser), checked at once against this host's root (red "Not the key of this host's root: pick the root key kept at install."); Replace asks "Replace it?" · agents keep working (corrected 2026-10-25: the longer "Replace the intermediate?" did not fit beside the Yes/No buttons at 80 columns; the mockup had hidden the overflow), the password in the bar, four steps (your own CA: the last three), one result line ("put the key offline again" for the OpenVIBES CA). Afterwards Certificates shows the previous intermediate as trusted until its last agent certificate can have ended; it then goes by itself.
56. Sub-project 4b (user, 2026-10-25, `certs4b.py`, all 11 "LGTM"): Install step 3 offers (•) Your own CA / ( ) Import from your PKI / ( ) OpenVIBES makes one; Import adds the rows Certificate and Private key ("not added yet"), Next once both are added. Certificate: Paste it (ours first, then the CAs above it; the root may be left out) or From a file (a .pem, or a .p12 / .pfx with the key in it; its password asked in the bar). Checked at once, one green line each (name · may sign certificates · valid until; chain › root) or one red line saying what to ask the PKI for (missing CA in the chain, not a CA, path length allows no CA below, under 90 days, RSA under 2048 bits, wrong password, wrong key); a locked PEM key asks its password in the bar. After a .p12 the help line says to delete the file. Maintenance › Certificates shows "from your PKI · until …" and "Signed by" the chain; Replace imports the next one through the same rows and refuses a different root ("Agents would stop trusting this host").
57. Sub-project 4c (user, 2026-10-26, `certs4c.py`, all 13 "LGTM"; replaces approved.md 36's web address question): as other self-hosted tools do it. Install asks nothing about the console's certificate (step 3 keeps only the agent CA question); no ACME, no proxy mode. Maintenance › Certificates shows "Agents" (was "Web and agents") and a new "Console" row ("from the platform · renewed with the agents" / "your own · {name} · until …", amber with the days left within 30 days, red once ended), and a third action "Console certificate" ("use your own" / "use a new one, or go back to the platform's"). Use your own certificate: Certificate and Private key rows as 4b's import (paste, file, .p12 with password), note "For the console in the browser only; agents keep the platform's."; checked at once (server use, valid until, which of the console's names it covers; refused: none of the names, a CA certificate, not for servers, expired, not valid yet, wrong key); "Use it? the console restarts"; result "The console uses your certificate · until …". Once yours is in: "Use a new one" / "Go back to the platform's" ("Go back? the console restarts"). Status warns 30 days before yours ends ("▲ Console certificate: yours ends {date}, in {n} days" · "Use a new one in Maintenance › Certificates."), red once it has ended. A reverse proxy is the user's business: its name goes under Names.
58. Sub-project 5 (Operating system, 2026-10-28, `os2.py` rule 19; built as arrows, not letters, rule 18): Maintenance's second entry, on every install with dnf. The page shows `NAME · kernel K · checked N minutes ago` and `▲ N updates available, M for security · includes a new kernel` (amber `▲` and security count), or `✓ Up to date`, or `Check again asks dnf what is waiting.` before the first check. Entries: Update everything (`23 packages, then a restart`; only when something is waiting), Check again (no question), Restart now (only when a restart is needed). Update asks `Install 23 updates?` · `restart after` (`no restart` otherwise), Restart asks `Restart this host?` · `about 1 minute`, starting on No. A running update goes on when the screen is left and Home shows the result. After an update that needs a restart the page offers Restart now / Later as entries (osupdate.py's `r`/`l` keys follow rule 18). Hosts without dnf: `This system has no package manager OpenVIBES knows (dnf).` The Maintenance menu value is `AlmaLinux 9.6 · 23 updates, 4 for security`.
59. Appliance console sign-in (user, 2026-11-27, `signin.py`, all 5 "all yes"; #565): the console starts on "Sign in to this appliance" (logo, location `HOST · Sign in`, one empty line under the header) with Account, Password (dots) and Sign in ("opens the menu"); Enter moves on, Enter on Sign in checks. The help line says what to type; a wrong password is said in red with the tries left before a 10-minute lock (3 wrong ones), the password is cleared and the account kept. Under it, the console's address and the SSH line. Signed in: Home, the location naming the account (`openvibes-va · lime`); Log out returns to an empty sign-in screen. The █ cursor stays (the user asked, kept as the TUI's).
60. Appliance settings and OS access (user, 2026-11-27, `osaccess.py`, all 10 "the mockups looks good"; #566, ruling #554): Home's System is named Appliance settings ("network, time, SSH, OS access, restart"); it adds OS access above Restart, and on the appliance Maintenance has no Shell. OS access lists Read only ("look at everything, change nothing"), User (amber, "danger: a shell as ACCOUNT") and Root (red, "bigger danger: a shell as root"), with a help line each. Read only asks Yes first and opens a shell that can read everything and change nothing; User asks No first; Root asks nothing but `root` typed in the bar, its warning in red, no password. Each shell starts with two lines: the level, how to get back (`exit`), logged, the time.
61. Appliance updates (user, 2026-11-27, `updates.py`, all 11 "all yes"; #567, Decision #664): Home's status line says when a release installs ("▲ 0.3.3 installs tonight, 03:00–05:00"). Appliance settings gets **Updates** under SSH ("OpenVIBES and security fixes · 03:00–05:00"): [x] New OpenVIBES releases (backed up first, then installed), Operating system (Space: security fixes only · everything · none), Window (typed HH:MM–HH:MM), [x] Restart when needed (inside the window only), Apply (asks "Change the updates?"); as shipped both are on, security fixes only, 03:00–05:00. Maintenance › Update OpenVIBES on the appliance: the release from GitHub as one signed file ("downloads N MB, checks its signature"), Check again; the steps start with Download the update file and Check its signature (a bad signature stops there, nothing changed); without internet it says GitHub cannot be reached and Update now waits.
62. Appliance Reset (user, 2026-12-01, `reset.py`, all 8 "all yes"; #667): on the appliance, Maintenance's last entry is **Reset** ("back to a fresh appliance, as after the install") instead of Uninstall; off the appliance Uninstall is unchanged. The page has no Keep the data / Remove everything choice: two lines say what goes (findings, alarms, cases, users, certificates, keys, settings) and what stays (this menu, its accounts, Appliance settings, the packages on the disk). Rows: Back up first (as in Update, rule 37) with Save in folder, [ ] Delete old backups (off: earlier backups stay; the backup made now always stays), Type {host} to confirm (✓ when it matches), Reset. The question "Reset this appliance?" · `backup first` / `no backup` starts on No (rule 47). Steps: Database backup, Stop and disable services, Close firewall ports, Remove the platform's packages, Delete the data and settings; the admin tool, the appliance marker, the package source and the accounts stay. Done: "✓ The appliance is reset", the backup's path with "Copy it off this appliance. Agents must be enrolled again.", Enter opens Setup, which installs from the disk; its last entry is Log out, not Quit.
63. Appliance offline updates (user, 2026-12-05, `offline.py`, all 13 "LGTM"; #568, Decision #664): Appliance settings gets **Offline updates** under Updates ("off · an SFTP account for update files"). The page says uploads go over SFTP and the account can only drop files (no shell, no reading, no listing). Rows: [ ] SFTP drop account (the account is `openvibes-drop`, off as shipped; the first account has none), Keys (keys only, no passwords; Enter pastes one public key, checked at once; with keys, a list where Enter on a key asks "Remove the key …?" on No, and Add a key), Apply (asks "Turn on the SFTP drop?", Yes first). Done says where to upload with any SFTP client (host, port, user, put the file in the top folder), no command. A file in the drop is used as GitHub's would be: with New OpenVIBES releases on it installs in the window (Home's "▲ 0.3.3 installs tonight"); Maintenance › Update OpenVIBES shows "0.3.3 in the drop · uploaded …" and Update now "checks the file's signature, then installs"; the steps start with Check its signature (no download). Installed, or not signed by OpenVIBES (stops there, nothing changed), the file is deleted from the drop.
64. Console sign-in for two-step sign-in and password sign-in off (user, 2026-12-05, `mfa.py`, "Looks great!"; #691): Maintenance › Console sign-in lists Reset the admin password, Single sign-on, **Password sign-in** ("off · single sign-on only" / "on · usernames and passwords too") and **Two-step sign-in** (the admin's). Enter on Password sign-in when off asks "Turn password sign-in on again?" (starts on Yes: it only lets more in) and says "Password sign-in is on. Sign in as admin, then fix single sign-on." Enter on Two-step sign-in asks "Reset the admin's two-step sign-in?" (starts on No). Over SSH or at the console: the way back when single sign-on breaks with passwords off.
65. No certificate questions at install (user, 2026-12-10, `noca1.py`, `noca2.py`, `noca3.py`; #744, Decision #743; replaces the CA choice of 56 and the Root key file of 55 for new installs): Quick install asks Host name and Other names only ("The name agents and browsers use." / "More names agents may use, comma-separated."); Choose what to install is Names › Ports › Review (Welcome: "names, ports"). The agent CA's root key is kept on the host, so nothing is moved offline; Finished shows the console certificate's SHA-256 (two lines, "Certificate SHA-256") and "Next: sign in, set your own password, then add hosts under Enrollment." The console's certificate is self-signed, apart from the agent CA ("yes, make it really self-signed"). Maintenance › Certificates says what is for agents ("We just need to make sure that the certificate settings there are for agents"): Agent certificates, Agent names, Agent CA, Previous agent CA, then Web certificate ("self-signed · until …"; "Web certificate is good … instead of saying 'the platform's' just say self-signed"); the actions are Agent names, Replace the agent CA ("a new one, signed here") and Web certificate ("use your own"). Replace the agent CA with the kept key: "Nothing changes until Replace.", Root key "✓ kept on this host", Replace "a new agent CA, signed here"; the steps start with "Making the new agent CA"; done "Replaced · agents move over in 30 days" with no key to put away.
66. The appliance installer (user, 2026-12-10, `instnet.py`, "Looks good"; #742): a Network step after Administrator (Keyboard › Disk › Administrator › Network › Confirm), opening on DHCP with the address it handed out; Fixed address adds Address and Gateway, filled from DHCP; DNS from DHCP or DNS servers; Time servers; Next. Checked as typed ("✗ 10.0.0.1 is not in 192.168.1.0/24, the address's network."), and Next refuses while it shows. Confirm lists Network, DNS servers and Time servers. Time zone stays UTC, the host name stays in Setup. The installer's other screens get the same look. Added while building (Claude, 2026-12-11): a Network port row when there is more than one wired port; "no cable" / "no answer" with Space to ask again; on the console font `»` for `▸`, `•` for `○` and `(●)` for `(•)`.
67. The host name against DNS (user, 2026-12-11, `dnsname.py`, "yes to both"; #746, Decisions #743, #766: agents always use the address, so the name is for browsers): Quick install, the install's Names step and Certificates › Names (was Agent names) look the host name up in the background when they open and after a name is typed. Help on Host name: "The name browsers use. Agents use this host's address, ADDRESS." In its place: "✓ DNS leads to this host (ADDRESS)." (green mark, on the Host name row only), or in amber on every row "▲ DNS does not know this name. Add it with the address ADDRESS, or open the console at https://ADDRESS." or "▲ DNS gives OTHER, not this host (ADDRESS). Correct it there, unless that is your proxy." A warning, never a refusal: Install, Next and Apply work as before.
68. The console behind a reverse proxy (user, 2026-12-11, `proxy.py`, all 8 "LGTM"; #749): Maintenance › Ports and addresses gets a last row, **Reverse proxy** ("none", or "NAME · through ADDRESS"; help "For a web proxy in front of the console, on another machine."; Enter Open). Its page (location `HOST · Maintenance › Reverse proxy`) has Proxy address ("none"; help "Where the proxy connects from. Sign-ins through it show the user's own address, not the proxy's.") and Public name ("HOST · the host name"; help "What people open in the browser. Links and single sign-on use it."). Both are typed in the bar and checked as typed: an address or a network, several with commas ("✗ an IP address or a network, such as 192.168.1.20 or 10.0.0.0/24."; wider than /8 refused); a name with a port only when people type one. Changed values read "NEW · was OLD" and Apply ("the console restarts") appears; when the public name changes it says in amber "▲ Single sign-on must allow the address https://NAME." and "Security keys made for the old name stop working: add them again.", and asks "Change the public name?" starting on No (else on Yes). Done, back on Ports and addresses. An empty value turns each one off.
69. Certificate files only from the upload folder (user, 2026-12-12, `pickfile.py`, "LGTM"; #781): "From a file on this host" becomes **From the upload folder** ("a .pem, or a .p12 / .pfx, uploaded over SFTP"; for keys "a .pem or .key file, uploaded over SFTP") in Setup's certificate step, Import from your PKI and Certificates › Replace. Enter opens **Choose an uploaded file**: only the certificate and key files (`.pem .crt .cer .key .p12 .pfx`) in the SFTP drop's upload folder, each with its size and upload time, newest first; no folders, no `..`; dim "Deleted from the folder once used." Empty: amber "No files uploaded yet." and "Upload over SFTP: turn on Appliance settings › Offline updates." with the drop off, or "Upload over SFTP: openvibes-drop @ ADDRESS, port PORT." with it on (`r` Look again). The folder is listed even with the drop off. A file is deleted from the folder once used; the help line then says "From NAME · deleted from the upload folder." No USB stick or other folder.
70. Every entry in its place (user, 2026-12-12, `menus.py`, "Looks good"; #782): the appliance's Home is Status, OpenVIBES, Appliance, Accounts, Shell, Power, Log out, each one kind of thing. OpenVIBES is the platform (Maintenance without Operating system); Appliance holds the settings only (Network, Time, Updates, Operating system); Accounts holds every account, SSH sign-in and the password (the SFTP drop and Login password moved there); Shell is OS access; Power holds Restart and Shut down, asking as before. Seven rows fill the frame, so Home's status line is gone. Built (Claude, 2026-12-12): the status line becomes Status's value ("● All 8 services running") and a release installing tonight OpenVIBES's ("▲ 0.4.0 installs tonight, 03:00–05:00"), so Home still says both. 69's empty-folder hint for the drop off now reads "Upload over SFTP: add an upload account under Accounts.", and with it on "Upload over SFTP: an upload account @ ADDRESS, port PORT."
71. Accounts (user, 2026-12-12, `accounts.py`, all 8 "LGTM"; #782): the list shows each account with its kind, password and keys ("administrator · password and 1 key", "upload · 1 key"), then Add an account and SSH sign-in. An account's page lists its keys (Enter asks "Remove this key?" on No), the signed-in account's Password, Add a key ("paste one, or generate one") and Remove the account ("Remove NAME?" on No, "its keys go with it"); the signed-in account and the last administrator cannot be removed. Add an account: Administrator ("signs in to this menu over SSH") or Upload ("SFTP only: drops files into the upload folder", all sharing the one folder); the name, no password field ("Lower-case letters, digits and -. No password: keys only."); the first key, Paste a public key (checked as pasted) or Generate a key pair (the private key shown once, "▲ Shown once. Copy it into a file on the computer that signs in.", "Only the public key stays on the appliance."). Built (Claude, 2026-12-12): the private key is drawn at the left edge without the mockup's frame, so a terminal copies it as shown; nothing is made until "I have copied it", and Esc there leaves with nothing made; an upload account's page also says where to upload ("Upload with any SFTP client: NAME @ ADDRESS, port 22.").
72. The installer's progress after erase (user, 2026-12-15, `insprog.py`, "Perfect LGTM"; #790): console 8 stays on OpenVIBES' screen until the restart instead of Anaconda's output. The five asked steps ticked, then **Installing** with Disk (the disk and its size), Packages ("214 of 512 · NAME"), Bootloader, Settings (accounts, network, firewall) and Restart ("remove the USB stick · restarting"), one line each, on one page; the running step has a one-cell mark, the bar the console spinner with "Step N of 5: NAME". A failed step is a red ✗ with one line, "The install stopped. Nothing else is written." and Enter shows Anaconda's screen with the whole error. Built (Claude, 2026-12-15): Bootloader before Settings, the order Anaconda runs them in (the mockup had Settings first).
