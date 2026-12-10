# Binary packaging: scripts/build-rpm.sh builds the release binaries with
# the pinned toolchain first; this spec only installs them.
%global debug_package %{nil}

# Every package creates its accounts in %%pre (%%sysusers_create_compat from
# its sysusers file), before its files are laid down: EL10's rpm leaves
# account creation to systemd's sysusers file trigger, which runs after the
# files, so files owned by the account would be left root:root (#729).
# After %%rename_pre, which renames an old account first.
# Upgrade from openvibes_NAME service accounts (admin TUI spec §2): rename
# the OS user and group before the new files are laid down. Inline because on
# the first upgrade no file of the new package exists yet. Stops the unit (and
# timer) first, remembering whether it ran; %%posttrans starts it again. If a
# process still runs as the old user, usermod could not rename it: start the
# unit again, remove the empty new account rpm may already have created from
# the sysusers file, and refuse, so rpm skips this package and the install
# stays consistent on the old name.
# An empty new account rpm may have created from the sysusers file is removed
# just before the rename. %%post then renames the PostgreSQL role.
%define rename_pre() \
old=openvibes_%1; new=openvibes-%1; \
if getent passwd $old >/dev/null; then \
    for u in %2 %{?3}; do systemctl is-active -q $u && touch /run/openvibes-restart-$u; systemctl stop $u 2>/dev/null; done; \
    if pgrep -u $old >/dev/null; then \
        echo "openvibes: processes still run as $old (PIDs $(pgrep -d, -u $old)); stop them and upgrade again" >&2; \
        for u in %2 %{?3}; do [ -e /run/openvibes-restart-$u ] && rm -f /run/openvibes-restart-$u && systemctl start $u; done; \
        getent passwd $new >/dev/null && userdel $new; getent group $new >/dev/null && groupdel $new; exit 1; \
    fi; \
    if getent passwd $new >/dev/null; then userdel $new || exit 1; fi; \
    if getent group $new >/dev/null && ! getent group $old >/dev/null; then :; elif getent group $new >/dev/null; then groupdel $new || exit 1; fi; \
    usermod -l $new $old || exit 1; \
fi; \
if getent group $old >/dev/null && ! getent group $new >/dev/null; then groupmod -n $new $old || exit 1; fi; :

# After the whole transaction: start again what %%rename_pre stopped, with the
# new units (User=openvibes-NAME) loaded.
%define restart_renamed() \
for u in %1 %{?2}; do \
    if [ -e /run/openvibes-restart-$u ]; then rm -f /run/openvibes-restart-$u; systemctl daemon-reload; systemctl start $u || :; fi; \
done; :

Name:           openvibes-platform
Version:        %{ov_version}
# Release builds use 1; CI builds pass ov_release=1.1.ci<run>, which sorts
# above the published 0.x.y-1 and below the next version, so a test
# install never looks identical to the published package (board #88).
Release:        %{?ov_release}%{!?ov_release:1}%{?dist}
Summary:        OpenVIBES platform services
License:        Apache-2.0
URL:            https://github.com/openvibes-project/openvibes-platform
BuildRequires:  systemd-rpm-macros
# openvibes-admin links the console, which checks single sign-on responses with xmlsec1.
BuildRequires:  xmlsec1-devel xmlsec1-openssl-devel libxml2-devel libtool-ltdl-devel clang pkgconf-pkg-config pam-devel

%description
OpenVIBES platform services.

%package -n openvibes-ingest
License:        Apache-2.0 AND BSD-3-Clause AND ISC AND MIT AND Unicode-3.0
Requires(pre):  shadow-utils procps-ng systemd
Summary:        OpenVIBES agent-facing ingest service
%{?systemd_requires}

%description -n openvibes-ingest
Receives enrollments, renewals, heartbeats, and findings from OpenVIBES agents over mTLS.
Also ships openvibes-netlog: UniFi IPS/IDS events (CEF over UDP syslog,
port 514) from registered network devices become alarms.

%package -n openvibes-distribution
License:        Apache-2.0 AND BSD-3-Clause AND ISC AND MIT AND Unicode-3.0
Requires(pre):  shadow-utils procps-ng systemd
Summary:        OpenVIBES rule distribution service
%{?systemd_requires}

%description -n openvibes-distribution
Serves operator-published, offline-signed rule bundles to enrolled OpenVIBES agents over mTLS.

%package -n openvibes-vulns
License:        Apache-2.0 AND BSD-3-Clause AND CDLA-Permissive-2.0 AND ISC AND MIT AND Unicode-3.0
Requires(pre):  shadow-utils procps-ng systemd
Summary:        OpenVIBES vulnerability feeds and matching
%{?systemd_requires}

%description -n openvibes-vulns
Fetches Fedora security advisories and matches them against the package
inventories OpenVIBES agents report.

%package -n openvibes-feed
License:        Apache-2.0 AND BSD-3-Clause AND CDLA-Permissive-2.0 AND ISC AND MIT AND Unicode-3.0
Requires(pre):  shadow-utils
Summary:        OpenVIBES signed data feed builder for air-gapped sites
%{?systemd_requires}

%description -n openvibes-feed
Runs on an internet-connected machine (the mirror): fetches the vulnerability
data the platform uses, signs it and writes a tree of plain files that
air-gapped platforms read from the mirror or from a carried bundle. It needs
no database and is not required by any other package. A daily timer builds
once the signing key exists.

%package -n openvibes-admin
License:        Apache-2.0 AND BSD-3-Clause AND CDLA-Permissive-2.0 AND ISC AND MIT AND Unicode-3.0 AND Zlib
Requires(pre):  shadow-utils procps-ng systemd
# The administration TUI: operators act through sudo, polkit and curl;
# Setup checks ports with ss (iproute).
Requires:       sudo polkit curl iproute
# %%postun compares the request's copy with cmp, under timeout, before
# removing it.
Requires(postun): diffutils coreutils
# The appliance's console sign-in module (packaging/appliance/
# openvibes-signin.cil, #728) is loaded and removed with semodule.
Requires(post): policycoreutils
Requires(postun): policycoreutils
# admin ships the migrations: an older console refuses the new schema and
# stays down, so dnf must upgrade the console with it (a fresh install
# without a console is unaffected).
Conflicts:      openvibes-console < %{version}
# The local model server is discontinued (#734): an update removes it; the
# assistant uses an external backend. %%posttrans removes what rpm leaves.
Summary:        OpenVIBES operator CLI and maintenance timer
%{?systemd_requires}

%description -n openvibes-admin
Schema migration, built-in CA, tokens, agents, and daily partition maintenance.

%package -n openvibes-signer
License:        Apache-2.0 AND BSD-3-Clause AND ISC AND MIT AND Unicode-3.0
Summary:        OpenVIBES rule signer for the site's own rules
# Its state directory's group is openvibes-operators, from openvibes-admin.
Requires:       openvibes-admin = %{version}-%{release}
Requires(pre):  openvibes-admin = %{version}-%{release}
Requires(pre):  shadow-utils
%{?systemd_requires}

%description -n openvibes-signer
Holds the site rule-signing key and signs the site's own rule sets for the
console, only after checking the publishing user's password and permission
itself. Listens on a Unix socket only the console can reach.

%package -n openvibes-fetch
License:        Apache-2.0 AND BSD-3-Clause AND CDLA-Permissive-2.0 AND ISC AND MIT AND Unicode-3.0
Summary:        OpenVIBES internet fetcher for the console's assistant
# The migration that creates its database role comes with openvibes-admin.
Requires:       openvibes-admin = %{version}-%{release}
Requires(pre):  shadow-utils
%{?systemd_requires}

%description -n openvibes-fetch
Looks up public vulnerability references for the console's assistant, one
short-lived process per request, only when an administrator turned internet
lookups on. Listens on a Unix socket only the console can reach.

%install
S=%{_sourcedir}
install -D -m 0755 $S/target/release/openvibes-ingest %{buildroot}%{_bindir}/openvibes-ingest
install -D -m 0755 $S/target/release/openvibes-admin %{buildroot}%{_bindir}/openvibes-admin
install -D -m 0755 $S/target/release/openvibes-distribution %{buildroot}%{_bindir}/openvibes-distribution
install -D -m 0644 $S/packaging/rpm/openvibes-distribution.service %{buildroot}%{_unitdir}/openvibes-distribution.service
install -D -m 0644 $S/packaging/rpm/openvibes-distribution.sysusers %{buildroot}%{_sysusersdir}/openvibes-distribution.conf
install -D -m 0640 $S/packaging/rpm/distribution.toml %{buildroot}%{_sysconfdir}/openvibes/distribution.toml
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-distribution/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-distribution/NOTICE
# The agent packages this release carries (decision #706), fetched and
# checked by scripts/fetch-agent-packages.sh.
mkdir -p %{buildroot}%{_datadir}/openvibes/agent-packages/%{ov_agent_version}
install -m 0644 $S/target/agent-packages/%{ov_agent_version}/* %{buildroot}%{_datadir}/openvibes/agent-packages/%{ov_agent_version}/
install -D -m 0755 $S/target/release/openvibes-signer %{buildroot}%{_bindir}/openvibes-signer
install -D -m 0644 $S/packaging/rpm/openvibes-signer.service %{buildroot}%{_unitdir}/openvibes-signer.service
install -D -m 0644 $S/packaging/rpm/openvibes-signer.sysusers %{buildroot}%{_sysusersdir}/openvibes-signer.conf
install -D -m 0640 $S/packaging/rpm/signer.toml %{buildroot}%{_sysconfdir}/openvibes/signer.toml
install -d -m 2750 %{buildroot}%{_sharedstatedir}/openvibes-signer
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-signer/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-signer/NOTICE
install -D -m 0755 $S/target/release/openvibes-fetch %{buildroot}%{_bindir}/openvibes-fetch
install -D -m 0644 $S/packaging/rpm/openvibes-fetch.socket %{buildroot}%{_unitdir}/openvibes-fetch.socket
install -D -m 0644 $S/packaging/rpm/openvibes-fetch@.service %{buildroot}%{_unitdir}/openvibes-fetch@.service
install -D -m 0644 $S/packaging/rpm/openvibes-fetch.preset %{buildroot}%{_prefix}/lib/systemd/system-preset/80-openvibes-fetch.preset
install -D -m 0644 $S/packaging/rpm/openvibes-fetch.sysusers %{buildroot}%{_sysusersdir}/openvibes-fetch.conf
install -D -m 0640 $S/packaging/rpm/fetch.toml %{buildroot}%{_sysconfdir}/openvibes/fetch.toml
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-fetch/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-fetch/NOTICE
install -D -m 0755 $S/target/release/openvibes-feed %{buildroot}%{_bindir}/openvibes-feed
install -D -m 0644 $S/packaging/rpm/openvibes-feed.service %{buildroot}%{_unitdir}/openvibes-feed.service
install -D -m 0644 $S/packaging/rpm/openvibes-feed.timer %{buildroot}%{_unitdir}/openvibes-feed.timer
install -D -m 0644 $S/packaging/rpm/openvibes-feed.preset %{buildroot}%{_prefix}/lib/systemd/system-preset/80-openvibes-feed.preset
install -D -m 0644 $S/packaging/rpm/openvibes-feed.sysusers %{buildroot}%{_sysusersdir}/openvibes-feed.conf
install -D -m 0640 $S/packaging/rpm/feed.toml %{buildroot}%{_sysconfdir}/openvibes/feed.toml
install -d -m 0755 %{buildroot}%{_sharedstatedir}/openvibes-feed
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-feed/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-feed/NOTICE
install -D -m 0755 $S/target/release/openvibes-vulns %{buildroot}%{_bindir}/openvibes-vulns
install -D -m 0644 $S/packaging/rpm/openvibes-vulns.service %{buildroot}%{_unitdir}/openvibes-vulns.service
install -D -m 0644 $S/packaging/rpm/openvibes-vulns.sysusers %{buildroot}%{_sysusersdir}/openvibes-vulns.conf
install -D -m 0640 $S/packaging/rpm/vulns.toml %{buildroot}%{_sysconfdir}/openvibes/vulns.toml
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-vulns/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-vulns/NOTICE
install -D -m 0644 $S/packaging/rpm/openvibes-ingest.service %{buildroot}%{_unitdir}/openvibes-ingest.service
install -D -m 0644 $S/packaging/rpm/openvibes-maintenance.service %{buildroot}%{_unitdir}/openvibes-maintenance.service
install -D -m 0644 $S/packaging/rpm/openvibes-maintenance.timer %{buildroot}%{_unitdir}/openvibes-maintenance.timer
install -D -m 0644 $S/packaging/rpm/openvibes-certificates.service %{buildroot}%{_unitdir}/openvibes-certificates.service
install -D -m 0644 $S/packaging/rpm/openvibes-certificates.timer %{buildroot}%{_unitdir}/openvibes-certificates.timer
install -D -m 0644 $S/packaging/rpm/openvibes-auto-update.service %{buildroot}%{_unitdir}/openvibes-auto-update.service
install -D -m 0644 $S/packaging/rpm/openvibes-auto-update.timer %{buildroot}%{_unitdir}/openvibes-auto-update.timer
install -D -m 0644 $S/packaging/rpm/openvibes-migrate.service %{buildroot}%{_unitdir}/openvibes-migrate.service
install -D -m 0644 $S/packaging/rpm/openvibes-rules-apply.service %{buildroot}%{_unitdir}/openvibes-rules-apply.service
install -D -m 0644 $S/packaging/rpm/openvibes-ingest.sysusers %{buildroot}%{_sysusersdir}/openvibes-ingest.conf
install -D -m 0755 $S/target/release/openvibes-netlog %{buildroot}%{_bindir}/openvibes-netlog
install -D -m 0644 $S/packaging/rpm/openvibes-netlog.service %{buildroot}%{_unitdir}/openvibes-netlog.service
install -D -m 0644 $S/packaging/rpm/openvibes-netlog.sysusers %{buildroot}%{_sysusersdir}/openvibes-netlog.conf
install -D -m 0640 $S/packaging/rpm/netlog.toml %{buildroot}%{_sysconfdir}/openvibes/netlog.toml
install -D -m 0644 $S/packaging/rpm/openvibes-admin.sysusers %{buildroot}%{_sysusersdir}/openvibes-admin.conf
install -D -m 0644 $S/packaging/appliance/openvibes-signin.cil %{buildroot}%{_datadir}/selinux/packages/targeted/openvibes-signin.cil
install -D -m 0640 $S/packaging/rpm/ingest.toml %{buildroot}%{_sysconfdir}/openvibes/ingest.toml
install -D -m 0640 $S/packaging/rpm/admin.toml %{buildroot}%{_sysconfdir}/openvibes/admin.toml
install -D -m 0644 $S/packaging/rpm/openvibes-operators.polkit.rules %{buildroot}%{_datadir}/polkit-1/rules.d/50-openvibes-operators.rules
install -D -m 0440 $S/packaging/rpm/openvibes-operators.sudoers %{buildroot}%{_sysconfdir}/sudoers.d/openvibes-operators
install -d -m 0700 %{buildroot}%{_sharedstatedir}/openvibes-ingest
for n in admin ingest distribution vulns; do
    install -D -m 0755 $S/packaging/rpm/rename-account.sh %{buildroot}%{_libexecdir}/openvibes/rename-account-$n
done
install -d -m 0755 %{buildroot}%{_sysconfdir}/openvibes/tls %{buildroot}%{_sysconfdir}/openvibes/pki
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-ingest/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-ingest/NOTICE
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-admin/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-admin/NOTICE

%pre -n openvibes-ingest
%rename_pre ingest openvibes-ingest.service
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-ingest.sysusers
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-netlog.sysusers
%post -n openvibes-ingest
%{_libexecdir}/openvibes/rename-account-ingest post ingest %{_sysconfdir}/openvibes/ingest.toml
%systemd_post openvibes-ingest.service openvibes-netlog.service
%posttrans -n openvibes-ingest
%restart_renamed openvibes-ingest.service
%preun -n openvibes-ingest
%systemd_preun openvibes-ingest.service openvibes-netlog.service
%postun -n openvibes-ingest
%systemd_postun_with_restart openvibes-ingest.service openvibes-netlog.service

%pre -n openvibes-distribution
%rename_pre distribution openvibes-distribution.service
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-distribution.sysusers
%post -n openvibes-distribution
%{_libexecdir}/openvibes/rename-account-distribution post distribution %{_sysconfdir}/openvibes/distribution.toml
%systemd_post openvibes-distribution.service
%posttrans -n openvibes-distribution
%restart_renamed openvibes-distribution.service
%preun -n openvibes-distribution
%systemd_preun openvibes-distribution.service
%postun -n openvibes-distribution
%systemd_postun_with_restart openvibes-distribution.service

%pre -n openvibes-signer
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-signer.sysusers
%post -n openvibes-signer
%systemd_post openvibes-signer.service
%preun -n openvibes-signer
%systemd_preun openvibes-signer.service
%postun -n openvibes-signer
%systemd_postun_with_restart openvibes-signer.service

%pre -n openvibes-fetch
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-fetch.sysusers
%post -n openvibes-fetch
%systemd_post openvibes-fetch.socket
%preun -n openvibes-fetch
%systemd_preun openvibes-fetch.socket
%postun -n openvibes-fetch
%systemd_postun_with_restart openvibes-fetch.socket

%pre -n openvibes-feed
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-feed.sysusers
%post -n openvibes-feed
%systemd_post openvibes-feed.timer
# The preset enables the timer, but enabling does not start it: a first install
# starts it now (idle until the key exists) instead of waiting for a reboot,
# unless a site preset disabled it.
if [ "$1" -eq 1 ] && [ -d /run/systemd/system ] && systemctl is-enabled --quiet openvibes-feed.timer; then systemctl start openvibes-feed.timer >/dev/null 2>&1 || :; fi
%preun -n openvibes-feed
%systemd_preun openvibes-feed.timer openvibes-feed.service
%postun -n openvibes-feed
%systemd_postun openvibes-feed.timer openvibes-feed.service

%pre -n openvibes-vulns
%rename_pre vulns openvibes-vulns.service
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-vulns.sysusers
%post -n openvibes-vulns
%{_libexecdir}/openvibes/rename-account-vulns post vulns %{_sysconfdir}/openvibes/vulns.toml
%systemd_post openvibes-vulns.service
%posttrans -n openvibes-vulns
%restart_renamed openvibes-vulns.service
%preun -n openvibes-vulns
%systemd_preun openvibes-vulns.service
%postun -n openvibes-vulns
%systemd_postun_with_restart openvibes-vulns.service

%pre -n openvibes-admin
%rename_pre admin openvibes-maintenance.service openvibes-maintenance.timer
%sysusers_create_compat %{_sourcedir}/packaging/rpm/openvibes-admin.sysusers
%post -n openvibes-admin
%{_libexecdir}/openvibes/rename-account-admin post admin %{_sysconfdir}/openvibes/admin.toml
%systemd_post openvibes-maintenance.timer openvibes-certificates.timer openvibes-auto-update.timer
# The console's certificate chain is public, and the TUI reads its expiry
# (before this version it was 0640): upgrades make it readable at once.
[ -f %{_sysconfdir}/openvibes/tls/console-chain.pem ] && chmod 0644 %{_sysconfdir}/openvibes/tls/console-chain.pem || :
# A host set up before the renewal timer existed: the preset applies only on
# first install and Setup's services step enabled the timers back then, so
# enable it here (not on a first install: Setup does that).
if [ $1 -ge 2 ] && [ -f %{_sysconfdir}/openvibes/tls/setup-names ]; then
    systemctl enable -q --now openvibes-certificates.timer || :
fi
# The appliance's automatic updates (#675) run from this timer; an appliance
# from before it gets it on this upgrade. Elsewhere the unit's condition
# keeps it idle, and it stays disabled.
if [ -f %{_sysconfdir}/openvibes/appliance ]; then
    systemctl enable -q --now openvibes-auto-update.timer || :
fi
# The appliance's console sign-in may check a password under SELinux
# (#728); only there: it widens agetty's domain, which other hosts keep as
# shipped. A new appliance gets it from the kickstart, which marks it after
# the packages are in. Priority 200, the targeted store, loaded if SELinux is
# enabled.
if [ -f %{_sysconfdir}/openvibes/appliance ] && [ -e /etc/selinux/config ] && (. /etc/selinux/config && [ "$SELINUXTYPE" = targeted ]); then
    { semodule -n -s targeted -X 200 -i %{_datadir}/selinux/packages/targeted/openvibes-signin.cil &&
        { ! selinuxenabled || load_policy; }; } ||
        echo "openvibes-admin: the SELinux module openvibes-signin could not be installed or loaded; the console sign-in refuses every password under enforcing SELinux (SSH still works)" >&2
fi
%posttrans -n openvibes-admin
%restart_renamed openvibes-maintenance.service openvibes-maintenance.timer
# Before v0.2.7 Setup's agent.toml for the local agent listed collectors
# without services: add it to that exact line only (one log line, never fails).
%{_bindir}/openvibes-admin helper agent-config-upgrade || :
%preun -n openvibes-admin
%systemd_preun openvibes-maintenance.timer openvibes-certificates.timer openvibes-auto-update.timer
%postun -n openvibes-admin
%systemd_postun openvibes-maintenance.timer openvibes-certificates.timer openvibes-auto-update.timer
# Erase only: an upgrade keeps (and its %%post reloads) the sign-in module.
if [ $1 -eq 0 ] && semodule -l 2>/dev/null | grep -qx openvibes-signin; then
    semodule -n -s targeted -X 200 -r openvibes-signin >/dev/null 2>&1 || :
    selinuxenabled && load_policy || :
fi
# Removed: an import staged but not installed goes, its key included (tmpfs,
# never needed without this tool). From a host never installed (no
# setup.toml) an abandoned "Your own CA" request goes too (an older
# version's staged import under it as well), its key included, and the
# folders it made when left empty (never fails). So does the operator's copy of the request
# that ca-request recorded, only while it is still that request: a regular
# file (a link is never followed, a FIFO never read) with the same bytes.
# cmp runs under a timeout, so a FIFO swapped in after the checks can never
# hang dnf remove.
if [ $1 -eq 0 ]; then
    rm -rf /run/openvibes-import
fi
if [ $1 -eq 0 ] && [ ! -e %{_sysconfdir}/openvibes/setup.toml ]; then
    request=%{_sysconfdir}/openvibes/pki/request
    copy=$(cat "$request/copy" 2>/dev/null) || :
    if [ -n "$copy" ] && [ -f "$copy" ] && [ ! -L "$copy" ] && [ ! -p "$copy" ] &&
        timeout 5 cmp -s "$copy" "$request/intermediate.csr"; then
        rm -f "$copy"
    fi
    rm -rf "$request"
    rmdir %{_sysconfdir}/openvibes/pki %{_sysconfdir}/openvibes 2>/dev/null || :
fi
# A new or upgraded rules package is published after the whole transaction,
# by the new admin binary (the unit skips unless Setup ran and is idle).
# Priority below systemd's restart trigger; the unit also waits for migrate.
%transfiletriggerin -P 900000 -n openvibes-admin -- %{_datadir}/openvibes/rules
systemctl start --no-block openvibes-rules-apply.service >/dev/null 2>&1 || :
# The same for an agent installed or upgraded in a later transaction (it
# may only now know the services collector).
%transfiletriggerin -n openvibes-admin -- %{_bindir}/openvibes-agent
%{_bindir}/openvibes-admin helper agent-config-upgrade || :

%files -n openvibes-ingest
%dir %{_licensedir}/openvibes-ingest
%license %{_licensedir}/openvibes-ingest/LICENSE
%license %{_licensedir}/openvibes-ingest/NOTICE
%{_bindir}/openvibes-ingest
%{_unitdir}/openvibes-ingest.service
%{_sysusersdir}/openvibes-ingest.conf
%dir %{_libexecdir}/openvibes
%{_libexecdir}/openvibes/rename-account-ingest
%dir %{_sysconfdir}/openvibes
%dir %{_sysconfdir}/openvibes/tls
%dir %{_sysconfdir}/openvibes/pki
%config(noreplace) %attr(0640, root, openvibes-ingest) %{_sysconfdir}/openvibes/ingest.toml
%{_bindir}/openvibes-netlog
%{_unitdir}/openvibes-netlog.service
%{_sysusersdir}/openvibes-netlog.conf
%config(noreplace) %attr(0640, root, openvibes-netlog) %{_sysconfdir}/openvibes/netlog.toml
%dir %attr(0700, openvibes-ingest, openvibes-ingest) %{_sharedstatedir}/openvibes-ingest

%files -n openvibes-distribution
%dir %{_licensedir}/openvibes-distribution
%license %{_licensedir}/openvibes-distribution/LICENSE
%license %{_licensedir}/openvibes-distribution/NOTICE
%{_bindir}/openvibes-distribution
%{_unitdir}/openvibes-distribution.service
%{_sysusersdir}/openvibes-distribution.conf
%dir %{_libexecdir}/openvibes
%{_libexecdir}/openvibes/rename-account-distribution
%dir %{_sysconfdir}/openvibes
%dir %{_sysconfdir}/openvibes/tls
%dir %{_sysconfdir}/openvibes/pki
%config(noreplace) %attr(0640, root, openvibes-distribution) %{_sysconfdir}/openvibes/distribution.toml
%dir %{_datadir}/openvibes
%{_datadir}/openvibes/agent-packages

%files -n openvibes-signer
%dir %{_licensedir}/openvibes-signer
%license %{_licensedir}/openvibes-signer/LICENSE
%license %{_licensedir}/openvibes-signer/NOTICE
%{_bindir}/openvibes-signer
%{_unitdir}/openvibes-signer.service
%{_sysusersdir}/openvibes-signer.conf
%dir %{_sysconfdir}/openvibes
%config(noreplace) %attr(0640, root, openvibes-signer-clients) %{_sysconfdir}/openvibes/signer.toml
# setgid: status.json takes the operators' group; the key and versions are 0600.
%dir %attr(2750, openvibes-signer, openvibes-operators) %{_sharedstatedir}/openvibes-signer

%files -n openvibes-fetch
%dir %{_licensedir}/openvibes-fetch
%license %{_licensedir}/openvibes-fetch/LICENSE
%license %{_licensedir}/openvibes-fetch/NOTICE
%{_bindir}/openvibes-fetch
%{_unitdir}/openvibes-fetch.socket
%{_unitdir}/openvibes-fetch@.service
%{_prefix}/lib/systemd/system-preset/80-openvibes-fetch.preset
%{_sysusersdir}/openvibes-fetch.conf
%dir %{_sysconfdir}/openvibes
%config(noreplace) %attr(0640, root, openvibes-fetch) %{_sysconfdir}/openvibes/fetch.toml

%files -n openvibes-feed
%dir %{_licensedir}/openvibes-feed
%license %{_licensedir}/openvibes-feed/LICENSE
%license %{_licensedir}/openvibes-feed/NOTICE
%{_bindir}/openvibes-feed
%{_unitdir}/openvibes-feed.service
%{_unitdir}/openvibes-feed.timer
%{_prefix}/lib/systemd/system-preset/80-openvibes-feed.preset
%{_sysusersdir}/openvibes-feed.conf
%dir %{_sysconfdir}/openvibes
%config(noreplace) %attr(0640, root, openvibes-feed) %{_sysconfdir}/openvibes/feed.toml
%dir %attr(0755, openvibes-feed, openvibes-feed) %{_sharedstatedir}/openvibes-feed

%files -n openvibes-vulns
%dir %{_licensedir}/openvibes-vulns
%license %{_licensedir}/openvibes-vulns/LICENSE
%license %{_licensedir}/openvibes-vulns/NOTICE
%{_bindir}/openvibes-vulns
%{_unitdir}/openvibes-vulns.service
%{_sysusersdir}/openvibes-vulns.conf
%dir %{_libexecdir}/openvibes
%{_libexecdir}/openvibes/rename-account-vulns
%dir %{_sysconfdir}/openvibes
%config(noreplace) %attr(0640, root, openvibes-vulns) %{_sysconfdir}/openvibes/vulns.toml

%files -n openvibes-admin
%dir %{_licensedir}/openvibes-admin
%license %{_licensedir}/openvibes-admin/LICENSE
%license %{_licensedir}/openvibes-admin/NOTICE
%{_bindir}/openvibes-admin
%{_unitdir}/openvibes-maintenance.service
%{_unitdir}/openvibes-maintenance.timer
%{_unitdir}/openvibes-certificates.service
%{_unitdir}/openvibes-certificates.timer
%{_unitdir}/openvibes-auto-update.service
%{_unitdir}/openvibes-auto-update.timer
%{_unitdir}/openvibes-migrate.service
%{_unitdir}/openvibes-rules-apply.service
%{_sysusersdir}/openvibes-admin.conf
%{_datadir}/selinux/packages/targeted/openvibes-signin.cil
%dir %{_libexecdir}/openvibes
%{_libexecdir}/openvibes/rename-account-admin
%dir %{_sysconfdir}/openvibes
%config(noreplace) %attr(0640, root, openvibes-admin) %{_sysconfdir}/openvibes/admin.toml
%{_datadir}/polkit-1/rules.d/50-openvibes-operators.rules
%config(noreplace) %attr(0440, root, root) %{_sysconfdir}/sudoers.d/openvibes-operators

%changelog
* Thu Sep 24 2026 itismelime <26064407+itismelime@users.noreply.github.com> - 0.1.0-1
- First package: openvibes-ingest, openvibes-distribution (rule bundles for
  agents, port 18424), openvibes-vulns (vulnerability feeds and matching),
  and openvibes-admin.
