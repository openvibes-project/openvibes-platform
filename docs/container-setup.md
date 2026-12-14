# Install with the container

The platform as one container, for a host that already runs Docker or
Podman. For a blank machine, the [appliance](quick-setup.md) is simpler.

You need Docker (with the compose plugin) or Podman on an x86_64 or arm64
host with cgroup v2 (current Debian, Ubuntu, Proxmox, TrueNAS SCALE,
Unraid 6.12 and later), 2 GB of RAM for up to 1,000 hosts
([sizing](sizing.md)), and a name the other hosts can resolve for it.

## 1. Get the files

From the [release](https://github.com/openvibes-project/openvibes-platform/releases/latest)'s
source, or the repository's `packaging/container/` folder, take
`compose.yaml` and `example.env` into one folder.

```sh
cp example.env .env && chmod 600 .env
```

Fill in `.env`:

- `OPENVIBES_HOSTNAME`: the name browsers use for this host;
- `OPENVIBES_EXTRA_NAMES`: this host's IP address, which agents connect to
  (the container cannot see it);
- `OPENVIBES_ADMIN_PASSWORD`: the password of the console's first
  administrator, `admin`; at least 15 characters. `.env` keeps it out of
  `compose.yaml`; a value typed straight into the compose file works too.

Ports, a reverse proxy and your own CA are in the same file, with the full
list in [components/container.md](components/container.md#configuration).

## 2. Start it

```sh
docker compose up -d
docker compose logs openvibes     # says where the console is
```

`podman compose` takes the same file. The first start sets the platform up,
which takes a few minutes; the log ends with the console's address. Open it,
sign in as `admin`, and continue at
[quick setup, step 4](quick-setup.md#4-add-a-second-host): the console
certificate warning (step 5) and adding hosts work the same.

The image is `ghcr.io/openvibes-project/openvibes-platform`, tagged with
each version and `latest`, for x86_64 and arm64. Pin a version with
`OPENVIBES_IMAGE=ghcr.io/openvibes-project/openvibes-platform:0.3.3` in
`.env`. Each is signed with cosign, keyless, by this repository's release
workflow:

```sh
cosign verify ghcr.io/openvibes-project/openvibes-platform:0.3.3 \
  --certificate-identity-regexp '^https://github.com/openvibes-project/openvibes-platform/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Data, updates and backups

All data lives on the compose file's named volumes (`etc`, `pgsql`, `admin`,
`console`, `feed`, `ingest`, `signer`, `vulns`, `backups`). Keep them:
removing the volumes removes the platform's data and its CA.

To update, pull the new image and recreate the container:

```sh
docker compose pull && docker compose up -d
```

The first start of a new image backs the database up to the `backups`
volume (`/var/backups/openvibes`, the newest three are kept), migrates it,
and starts the services. Back up the volumes themselves, especially `etc`
and `signer` (keys), with your usual tool.

Stopping takes up to a minute while PostgreSQL shuts down in order; use
`docker compose stop` and don't kill the container.
