#!/usr/bin/env bash
# Verifies installed openvibes-ingest, -distribution, -vulns, -admin, -signer, -fetch and -feed (run as root).
set -euo pipefail
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_stat() { # PATH MODE OWNER:GROUP
    [[ "$(stat -c '%a %U:%G' "$1")" == "$2 $3" ]] || fail "$1 is $(stat -c '%a %U:%G' "$1"), want $2 $3"
}
# Built packages (OV_CHECK_BUILT=1, after build-rpm.sh).
if [[ ${OV_CHECK_BUILT:-0} == 1 ]]; then
    rpms=${OV_RPM_TOPDIR:-target/rpm}/RPMS/x86_64
    for f in "$rpms"/openvibes-*.rpm; do
        # Its license folder is the package's own, so removing it leaves nothing.
        rpm -qpl "$f" | grep -qx '/usr/share/licenses/[^/]*' || fail "$f does not own its license folder"
    done
    # The agent packages the release carries (decision #706): the pinned
    # release's SHA256SUMS, byte for byte, and every file it lists.
    agent=$(sed -n 's/^version=//p' packaging/agent-release)
    sums=$(sed -n 's/^sha256sums=//p' packaging/agent-release)
    dist=$(ls "$rpms"/openvibes-distribution-[0-9]*.rpm)
    held=$(rpm -qlp "$dist" | grep "^/usr/share/openvibes/agent-packages/$agent/" | sed 's|.*/||' | sort)
    listed=$( (cut -d' ' -f3- "target/agent-packages/$agent/SHA256SUMS"; echo SHA256SUMS) | sort)
    [[ "$held" == "$listed" ]] || fail "openvibes-distribution does not carry agent $agent's files"
    rpm -qp --qf '[%{FILEDIGESTS} %{FILENAMES}\n]' "$dist" |
        grep -qx "$sums /usr/share/openvibes/agent-packages/$agent/SHA256SUMS" ||
        fail "openvibes-distribution carries another SHA256SUMS than the pinned one"
    echo "check-rpm (built): ok"
    exit 0
fi
for user in openvibes-ingest openvibes-distribution openvibes-vulns openvibes-admin; do
    getent passwd "$user" >/dev/null || fail "no user $user"
done
expect_stat /etc/openvibes/ingest.toml 640 root:openvibes-ingest
expect_stat /etc/openvibes/admin.toml 640 root:openvibes-admin
expect_stat /etc/openvibes/distribution.toml 640 root:openvibes-distribution
expect_stat /etc/openvibes/vulns.toml 640 root:openvibes-vulns
expect_stat /var/lib/openvibes-ingest 700 openvibes-ingest:openvibes-ingest
rpm -qc openvibes-ingest | grep -qx /etc/openvibes/ingest.toml || fail "ingest.toml not %config"
rpm -qc openvibes-admin | grep -qx /etc/openvibes/admin.toml || fail "admin.toml not %config"
rpm -qc openvibes-distribution | grep -qx /etc/openvibes/distribution.toml || fail "distribution.toml not %config"
rpm -qc openvibes-vulns | grep -qx /etc/openvibes/vulns.toml || fail "vulns.toml not %config"
[[ "$(rpm -q --qf '[%{FILENAMES} %{FILEFLAGS:fflags}\n]' openvibes-ingest openvibes-distribution openvibes-vulns openvibes-admin | grep -c '\.toml cn')" == 5 ]] || fail "configs not noreplace"
systemd-analyze verify /usr/lib/systemd/system/openvibes-ingest.service \
    /usr/lib/systemd/system/openvibes-distribution.service \
    /usr/lib/systemd/system/openvibes-vulns.service \
    /usr/lib/systemd/system/openvibes-maintenance.service \
    /usr/lib/systemd/system/openvibes-maintenance.timer \
    /usr/lib/systemd/system/openvibes-migrate.service || fail "unit verification"
# A plain `dnf upgrade` migrates before the services start (board #77).
for unit in ingest distribution vulns maintenance; do
    grep -q '^After=.*openvibes-migrate.service' /usr/lib/systemd/system/openvibes-$unit.service \
        && grep -q '^Wants=.*openvibes-migrate.service' /usr/lib/systemd/system/openvibes-$unit.service \
        || fail "openvibes-$unit.service does not start after openvibes-migrate.service"
done
grep -qx 'ExecStart=+/usr/bin/openvibes-admin helper upgrade-migrate' /usr/lib/systemd/system/openvibes-migrate.service \
    || fail "openvibes-migrate.service does not run helper upgrade-migrate (backup, then migrate)"
# Rules publish themselves after the rules package installs or upgrades: a
# transaction file trigger starts a unit that no one enables.
systemd-analyze verify /usr/lib/systemd/system/openvibes-rules-apply.service || fail "rules-apply unit verification"
grep -qx 'ExecStart=/usr/bin/openvibes-admin helper rules-apply' /usr/lib/systemd/system/openvibes-rules-apply.service \
    || fail "openvibes-rules-apply.service does not run helper rules-apply"
! grep -q '^\[Install\]' /usr/lib/systemd/system/openvibes-rules-apply.service || fail "rules-apply has an [Install]"
# An older console would refuse the schema this admin migrates to.
rpm -q --conflicts openvibes-admin | grep -Eqx 'openvibes-console < [0-9.]+' \
    || fail "openvibes-admin does not conflict with an older openvibes-console"
rpm -q --filetriggers openvibes-admin | grep -q '/usr/share/openvibes/rules' \
    || fail "openvibes-admin lacks the rules file trigger"
rpm -q --filetriggers openvibes-admin | grep -q 'openvibes-rules-apply.service' \
    || fail "the rules file trigger does not start openvibes-rules-apply.service"
# Setup's pre-0.2.7 agent.toml gets the services collector on upgrade.
rpm -q --scripts openvibes-admin | grep -q 'openvibes-admin helper agent-config-upgrade || :' \
    || fail "openvibes-admin's %posttrans does not run helper agent-config-upgrade"
rpm -q --filetriggers openvibes-admin | grep -q 'helper agent-config-upgrade' \
    || fail "openvibes-admin lacks the agent file trigger that runs helper agent-config-upgrade"
/usr/bin/openvibes-admin helper agent-config-upgrade || fail "helper agent-config-upgrade fails without Setup"
grep -q '^KillSignal=SIGINT' /usr/lib/systemd/system/openvibes-ingest.service || fail "unit lacks KillSignal=SIGINT (the drain signal)"
grep -q '^KillSignal=SIGINT' /usr/lib/systemd/system/openvibes-distribution.service || fail "distribution unit lacks KillSignal=SIGINT"
grep -q '^KillSignal=SIGINT' /usr/lib/systemd/system/openvibes-vulns.service || fail "vulns unit lacks KillSignal=SIGINT"
/usr/bin/openvibes-admin --help >/dev/null || fail "openvibes-admin does not run"
# Administration TUI operators (admin TUI spec §3).
getent group openvibes-operators >/dev/null || fail "no openvibes-operators group"
visudo -cf /etc/sudoers.d/openvibes-operators >/dev/null || fail "sudoers drop-in does not parse"
[[ "$(stat -c '%a %U' /etc/sudoers.d/openvibes-operators)" == "440 root" ]] || fail "sudoers drop-in mode"
[[ -f /usr/share/polkit-1/rules.d/50-openvibes-operators.rules ]] || fail "no polkit rule"
# Hyphenated service accounts (admin TUI spec §2) and the upgrade rename.
for n in admin ingest distribution vulns; do
    getent passwd openvibes-$n >/dev/null || fail "no openvibes-$n user"
    [[ -x /usr/libexec/openvibes/rename-account-$n ]] || fail "no rename-account-$n"
    rpm -q --scripts openvibes-$n | grep -q "old=openvibes_$n; new=openvibes-$n" || fail "openvibes-$n lacks the %pre rename"
    rpm -q --scripts openvibes-$n | grep -q "rename-account-$n post $n" || fail "openvibes-$n lacks the %post rename"
done
out=$(/usr/bin/openvibes-ingest --config /nonexistent 2>&1) && fail "ingest started without config"
[[ "$out" == *"invalid ingest configuration"* ]] || fail "ingest error: $out"
out=$(/usr/bin/openvibes-distribution --config /nonexistent 2>&1) && fail "distribution started without config"
[[ "$out" == *"invalid distribution configuration"* ]] || fail "distribution error: $out"
out=$(/usr/bin/openvibes-vulns --config /nonexistent 2>&1) && fail "vulns started without config"
[[ "$out" == *"invalid vulns configuration"* ]] || fail "vulns error: $out"
# The feed builder (the mirror): its own account, an idle-until-keyed daily timer.
getent passwd openvibes-feed >/dev/null || fail "no user openvibes-feed"
expect_stat /etc/openvibes/feed.toml 640 root:openvibes-feed
expect_stat /var/lib/openvibes-feed 755 openvibes-feed:openvibes-feed
rpm -qc openvibes-feed | grep -qx /etc/openvibes/feed.toml || fail "feed.toml not %config"
systemd-analyze verify /usr/lib/systemd/system/openvibes-feed.service \
    /usr/lib/systemd/system/openvibes-feed.timer || fail "feed unit verification"
grep -qx 'enable openvibes-feed.timer' /usr/lib/systemd/system-preset/80-openvibes-feed.preset || fail "feed timer is not enabled by preset"
grep -qx 'ConditionPathExists=/var/lib/openvibes-feed/feed.key' /usr/lib/systemd/system/openvibes-feed.service \
    || fail "feed service runs without a key"
out=$(/usr/bin/openvibes-feed --config /nonexistent build --out /tmp/feed-check --key /nonexistent 2>&1) && fail "feed built without a key"
[[ "$out" == *"feed.key"* || "$out" == *"nonexistent"* ]] || fail "feed error: $out"
getent passwd openvibes-netlog >/dev/null || fail "no user openvibes-netlog"
expect_stat /etc/openvibes/netlog.toml 640 root:openvibes-netlog
rpm -qc openvibes-ingest | grep -qx /etc/openvibes/netlog.toml || fail "netlog.toml not %config"
systemd-analyze verify /usr/lib/systemd/system/openvibes-netlog.service || fail "netlog unit verification"
grep -q '^KillSignal=SIGINT' /usr/lib/systemd/system/openvibes-netlog.service || fail "netlog unit lacks KillSignal=SIGINT"
grep -qx 'AmbientCapabilities=CAP_NET_BIND_SERVICE' /usr/lib/systemd/system/openvibes-netlog.service || fail "netlog cannot bind 514"
grep -q '^After=.*openvibes-migrate.service' /usr/lib/systemd/system/openvibes-netlog.service || fail "netlog starts before migrate"
# An upgraded host gets netlog with ingest (review: %systemd_post enables nothing on upgrade).
grep -q '^Wants=.*openvibes-netlog.service' /usr/lib/systemd/system/openvibes-ingest.service || fail "ingest does not pull in netlog"
out=$(/usr/bin/openvibes-netlog --config /nonexistent 2>&1) && fail "netlog started without config"
[[ "$out" == *"invalid netlog configuration"* ]] || fail "netlog error: $out"

# The SELinux modules compile against the policy (an unknown type or
# permission fails). -n: build the store only; it works with SELinux
# disabled, as in this container. Needs selinux-policy-targeted.
rpm -q selinux-policy-targeted >/dev/null || fail "install selinux-policy-targeted to check the SELinux modules"
# The appliance's console sign-in module (#728): shipped by openvibes-admin,
# loaded on an appliance only (not here: no /etc/openvibes/appliance).
signin_cil=/usr/share/selinux/packages/targeted/openvibes-signin.cil
[[ -f "$signin_cil" ]] || fail "no $signin_cil"
rpm -q --scripts openvibes-admin | grep -q "semodule -n -s targeted -X 200 -i $signin_cil" || fail "openvibes-admin does not load its SELinux module"
semodule -l | grep -qx openvibes-signin && fail "openvibes-signin loaded on a host that is not an appliance"
semodule -n -X 200 -i "$signin_cil" || fail "the sign-in SELinux module does not compile"
semodule -n -X 200 -r openvibes-signin || fail "the sign-in SELinux module does not remove"

# openvibes-signer (board #107): the socket's group, a state directory only
# it writes (setgid, so status.json reaches operators), and `seed` creating
# the key and version state once.
getent passwd openvibes-signer >/dev/null || fail "no user openvibes-signer"
getent group openvibes-signer-clients >/dev/null || fail "no group openvibes-signer-clients"
expect_stat /etc/openvibes/signer.toml 640 root:openvibes-signer-clients
expect_stat /var/lib/openvibes-signer 2750 openvibes-signer:openvibes-operators
rpm -qc openvibes-signer | grep -qx /etc/openvibes/signer.toml || fail "signer.toml not %config"
systemd-analyze verify /usr/lib/systemd/system/openvibes-signer.service || fail "signer unit verification"
for line in 'User=openvibes-signer' 'Group=openvibes-signer-clients' 'PrivateNetwork=yes' \
    'RestrictAddressFamilies=AF_UNIX' 'CapabilityBoundingSet=' 'ReadWritePaths=/var/lib/openvibes-signer'; do
    grep -qx "$line" /usr/lib/systemd/system/openvibes-signer.service || fail "signer unit lacks $line"
done
seed() { runuser -u openvibes-signer -g openvibes-signer-clients -- /usr/bin/openvibes-signer seed --min-version "$1"; }
lines=$(seed 3) || fail "signer seed failed"
grep -qE '^site site\.key [A-Za-z0-9_-]{43}$' <<<"$lines" || fail "seed printed no site trust line: $lines"
grep -qE '^site-alarms site\.key [A-Za-z0-9_-]{43}$' <<<"$lines" || fail "seed printed no site-alarms trust line"
expect_stat /var/lib/openvibes-signer/site.key 600 openvibes-signer:openvibes-operators
grep -q '"version": 2' /var/lib/openvibes-signer/versions.json || fail "seed did not set the next version to 3"
[[ "$(seed 1)" == "$lines" ]] || fail "a second seed changed the key"
grep -q '"version": 2' /var/lib/openvibes-signer/versions.json || fail "a second seed lowered the version"
out=$(/usr/bin/openvibes-signer --config /nonexistent 2>&1) && fail "signer started without config"
[[ "$out" == *"openvibes-signer:"* ]] || fail "signer error: $out"
# openvibes-fetch (assistant internet lookups): one process per connection,
# the socket reachable only by the console's group, the network allowed.
getent passwd openvibes-fetch >/dev/null || fail "no user openvibes-fetch"
getent group openvibes-console >/dev/null || fail "no group openvibes-console (the socket's group)"
expect_stat /etc/openvibes/fetch.toml 640 root:openvibes-fetch
rpm -qc openvibes-fetch | grep -qx /etc/openvibes/fetch.toml || fail "fetch.toml not %config"
grep -q '^database_url = .*user=openvibes-fetch' /etc/openvibes/fetch.toml || fail "fetch.toml has no database_url"
for u in openvibes-fetch.socket openvibes-fetch@.service; do
    systemd-analyze verify "/usr/lib/systemd/system/$u" || fail "fetch unit verification: $u"
done
for line in 'ListenStream=/run/openvibes-fetch/fetch.sock' 'SocketUser=root' 'SocketGroup=openvibes-console' \
    'SocketMode=0660' 'Accept=yes' 'MaxConnections=8' 'WantedBy=sockets.target'; do
    grep -qx "$line" /usr/lib/systemd/system/openvibes-fetch.socket || fail "fetch socket lacks $line"
done
for line in 'User=openvibes-fetch' 'StandardInput=socket' 'StandardOutput=socket' 'StandardError=journal' \
    'RuntimeMaxSec=30' 'CollectMode=inactive-or-failed' 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' 'CapabilityBoundingSet=' \
    'NoNewPrivileges=yes' 'ProtectSystem=strict' 'MemoryDenyWriteExecute=yes' 'ProtectProc=invisible' \
    'ProcSubset=pid' 'PrivateIPC=yes' 'RemoveIPC=yes' 'IPAddressDeny=link-local multicast'; do
    grep -qx "$line" /usr/lib/systemd/system/openvibes-fetch@.service || fail "fetch unit lacks $line"
done
systemctl is-enabled openvibes-fetch.socket >/dev/null || fail "openvibes-fetch.socket is not enabled after install"
out=$(/usr/bin/openvibes-fetch --config /nonexistent </dev/null 2>&1) && fail "fetch started without config"
[[ "$out" == *"openvibes-fetch:"* ]] || fail "fetch error: $out"
echo "check-rpm: ok"
