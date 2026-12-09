# Binary package. The build script prepares the embedded UI from the pinned,
# separately supplied npm cache and builds the release executable first.
%global debug_package %{nil}

Name:           openvibes-console
Version:        %{ov_version}
# Release builds use 1; CI builds pass ov_release=1.1.ci<run>, which sorts
# above the published 0.x.y-1 and below the next version, so a test
# install never looks identical to the published package (board #88).
Release:        %{?ov_release}%{!?ov_release:1}%{?dist}
Summary:        OpenVIBES web console
License:        Apache-2.0 AND BSD-3-Clause AND CDLA-Permissive-2.0 AND ISC AND MIT AND Unicode-3.0
URL:            https://github.com/openvibes-project/openvibes-platform
BuildRequires:  systemd-rpm-macros
# Single sign-on checks signed responses with xmlsec1 (samael builds against it).
BuildRequires:  xmlsec1-devel xmlsec1-openssl-devel libxml2-devel libtool-ltdl-devel clang pkgconf-pkg-config
Requires:       xmlsec1-openssl
Requires(pre):  shadow-utils
# The assistant's internet lookups (off until an administrator turns them on).
Recommends:     openvibes-fetch
# Profile pictures are converted by a sandboxed helper; it is built with libwebp.
%{?systemd_requires}
Source0:        %{console_npm_cache_name}

%description
Self-hosted web console for OpenVIBES platform administration and analysis.

%prep
# The validated source cache is consumed by scripts/build-console-rpm.sh.

%build

%check
printf '%s  %{SOURCE0}\n' '%{console_npm_cache_sha256}' | sha256sum --check --status

%install
S=%{console_repo_root}
install -D -m 0755 $S/target/release/openvibes-console %{buildroot}%{_bindir}/openvibes-console
install -D -m 0755 $S/target/release/openvibes-picture %{buildroot}%{_bindir}/openvibes-picture
install -D -m 0644 $S/packaging/rpm/openvibes-picture.socket %{buildroot}%{_unitdir}/openvibes-picture.socket
install -D -m 0644 $S/packaging/rpm/openvibes-picture@.service %{buildroot}%{_unitdir}/openvibes-picture@.service
install -D -m 0644 $S/packaging/rpm/openvibes-picture.preset %{buildroot}%{_prefix}/lib/systemd/system-preset/91-openvibes-picture.preset
install -D -m 0644 $S/packaging/rpm/openvibes-console.service %{buildroot}%{_unitdir}/openvibes-console.service
install -D -m 0644 $S/packaging/rpm/openvibes-console.sysusers %{buildroot}%{_sysusersdir}/openvibes-console.conf
install -D -m 0644 $S/packaging/rpm/openvibes-console.preset %{buildroot}%{_prefix}/lib/systemd/system-preset/90-openvibes-console.preset
install -D -m 0640 $S/packaging/rpm/console.toml %{buildroot}%{_sysconfdir}/openvibes/console.toml
install -D -m 0644 $S/LICENSE %{buildroot}%{_licensedir}/openvibes-console/LICENSE
install -D -m 0644 $S/NOTICE %{buildroot}%{_licensedir}/openvibes-console/NOTICE
install -d -m 0700 %{buildroot}%{_sharedstatedir}/openvibes-console
install -d -m 0755 %{buildroot}%{_sysconfdir}/openvibes/tls

# The account before the files (EL10's rpm creates it only afterwards,
# from systemd's sysusers file trigger; #729).
%pre
%sysusers_create_compat %{console_repo_root}/packaging/rpm/openvibes-console.sysusers
%post
%systemd_post openvibes-console.service openvibes-picture.socket
%preun
%systemd_preun openvibes-console.service openvibes-picture.socket
%postun
%systemd_postun_with_restart openvibes-console.service openvibes-picture.socket

%files
%dir %{_licensedir}/openvibes-console
%license %{_licensedir}/openvibes-console/LICENSE
%license %{_licensedir}/openvibes-console/NOTICE
%{_bindir}/openvibes-console
%{_bindir}/openvibes-picture
%{_unitdir}/openvibes-picture.socket
%{_unitdir}/openvibes-picture@.service
%{_prefix}/lib/systemd/system-preset/91-openvibes-picture.preset
%{_unitdir}/openvibes-console.service
%{_sysusersdir}/openvibes-console.conf
%{_prefix}/lib/systemd/system-preset/90-openvibes-console.preset
%dir %{_sysconfdir}/openvibes
%dir %{_sysconfdir}/openvibes/tls
%config(noreplace) %attr(0640, root, openvibes-console) %{_sysconfdir}/openvibes/console.toml
%dir %attr(0700, openvibes-console, openvibes-console) %{_sharedstatedir}/openvibes-console

%changelog
* Fri Sep 25 2026 itismelime <26064407+itismelime@users.noreply.github.com> - 0.1.0-1
- Add the hardened OpenVIBES web console service package.
