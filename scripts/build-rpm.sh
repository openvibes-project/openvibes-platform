#!/usr/bin/env bash
# Builds target/rpm/RPMS/<arch>/openvibes-{ingest,distribution,vulns,admin,signer,fetch,feed}-*.rpm.
# openvibes-distribution carries the agent packages pinned in
# packaging/agent-release (scripts/fetch-agent-packages.sh, decision #706).
# OV_VERSION overrides the package version (a lower one for the update test);
# OV_RPM_TOPDIR the rpmbuild directory (default target/rpm); OV_RELEASE the
# RPM release (default 1; CI sets 1.1.ci<run>, board #88).
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_NET_GIT_FETCH_WITH_CLI=true
packages=(-p openvibes-ingest -p openvibes-distribution -p openvibes-vulns -p openvibes-admin -p openvibes-signer -p openvibes-netlog -p openvibes-fetch -p openvibes-feed)
cargo build --release --locked "${packages[@]}"
# The agent packages the release carries (decision #706).
scripts/fetch-agent-packages.sh >/dev/null
agent_version=$(sed -n 's/^version=//p' packaging/agent-release)
version=${OV_VERSION:-$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)}
topdir=${OV_RPM_TOPDIR:-$PWD/target/rpm}
rpmbuild -bb packaging/rpm/openvibes-platform.spec \
    --define "_topdir $topdir" --define "_sourcedir $PWD" \
    --define "ov_version $version" --define "ov_release ${OV_RELEASE:-1}" \
    --define "ov_agent_version $agent_version"
ls "$topdir"/RPMS/*/openvibes-*.rpm
