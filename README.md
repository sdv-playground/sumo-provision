# sumo-provision

Control plane for provisioning and updating **development / test rigs** that run
the sumo stack. Two passive "towers" plus an active orchestrator turn rig bring-up
and software updates into a button-press, instead of hand-run per-rig scripts.

> **⚠ Development / test only.** This is lab infrastructure — not a production
> OTA or fleet-management system, and not for managing real vehicles. See
> [`architecture.md`](architecture.md) for why the dev-only scope is load-bearing.

## What's inside

- **Tower 1 — Identity & Key Authority** (`sumo-ca`): device identity and key
  material. Blind to software.
- **Tower 2 — Software & Signing** (`sumo-hub`): content store, releases,
  channels, and the software signing key. It keeps no per-rig state.
- **Orchestrator**: the only component that talks to both a tower and a rig —
  reports rig state, asks for an update, and flashes over SOVD.

Neither tower ever connects to a rig; the orchestrator is the single dual-homed
component. The full rationale, wire contracts, and crypto model are in
[`architecture.md`](architecture.md) — the living source of truth for this repo.
What the parts do together during an update, from release to verdict, is in
[`update-behaviour.md`](update-behaviour.md).

## Status

Early development. Nothing here is stable yet. The architecture is documented
first ([`architecture.md`](architecture.md)); code lands against the roadmap in
that document.

## Stack

Rust · Docker (`docker-compose` for local bring-up) · Postgres (metadata) ·
filesystem blob store (ciphertext blobs) · on-disk key files (CA and signing
keys).

## Setup (Ubuntu 24.04)

```sh
./install-deps.sh
```

Installs the Rust toolchain, Docker + the Compose v2 plugin, and shellcheck.
Idempotent — safe to re-run.

## Run it locally

```sh
./start.sh
```

Builds and starts both towers (`sumo-ca` on `:8080`, `sumo-hub` on `:8081`) plus
the backing services (postgres, minio — minio is started but no tower uses it;
blobs live under `data/blobs`), then waits. Press Ctrl-C to shut everything
down cleanly. Probe a tower with:

```sh
cargo run -p cli -- hub ping            # Tower 2 health/version
cargo run -p cli -- hub publish FILE    # publish an artifact
cargo run -p cli -- hub channel NAME    # a channel's desired vehicle tree
cargo run -p cli -- ca ping             # Tower 1 health/version
```

Drive a unit over SOVD `/v1`. The unit states its own identity and update
target, so the common case needs no options; the connection comes from the
environment (`SUMO_UNIT_URL`, default `http://localhost:4000`; `SUMO_HUB_URL`,
`SUMO_CA_URL`; the token from `SOVD_TOKEN`, or `SOVD_MINTER_URL` +
`SOVD_MINTER_OPERATOR_TOKEN`):

```sh
cargo run -p cli -- unit status            # identity, target, update state, components
cargo run -p cli -- unit plan RELEASE      # what an update to RELEASE would do (reads only)
cargo run -p cli -- unit update RELEASE [--trial] [--only COMPONENT]
cargo run -p cli -- unit commit            # node verdict: commit the open trial
cargo run -p cli -- unit rollback [--no-restart]  # roll it back; the node restarts unless told not to
cargo run -p cli -- unit restart           # restart the node, wait for the new boot
cargo run -p cli -- unit wait              # wait until the unit answers
cargo run -p cli -- unit provision         # provision a factory-fresh unit (refused once provisioned)
```

`unit provision` asks the unit for a certificate request for its
`device-decrypt` key, registers and enrolls the unit at the CA under the
identification it states, mints its key store, installs it, waits for the node
restart that activates it and reads back that the unit states itself
provisioned. A unit that already states itself provisioned is refused before
anything is written; there is no way back without a factory reset.

`RELEASE` is a channel name the hub serves. The `rig` verbs below still work;
`state`, `apply`, `campaign`, `commit-trials` and `rollback-trials` are replaced
by `unit status`, `plan`, `update`, `commit` and `rollback`.

Drive a rig over SOVD (`--url` / `SUMO_RIG_URL`):

```sh
cargo run -p cli -- rig state                        # the observed vehicle tree
cargo run -p cli -- rig diff --channel NAME [--plan] # rig vs a channel
cargo run -p cli -- rig campaign --channel NAME --device-id ID [--execute] [--no-commit]
cargo run -p cli -- rig commit-trials --device-id ID    # node verdict: commit the open trial
cargo run -p cli -- rig rollback-trials --device-id ID  # node verdict: roll it back
cargo run -p cli -- rig install-keystore --suit FILE --device-id ID  # from `ca mint-keystore`
```

The commands that write to the rig take `--device-id` and a token
(`--token`, or `--minter-url` + `--operator-token`); `rig campaign` narrows a
channel that serves several targets with `--device` / `--architecture`. `--dialect v1|legacy` (`SUMO_SOVD_DIALECT`)
picks the SOVD tree the CLI speaks to the rig: `v1` is ISO 17978-3, `legacy`
the original tree; the `unit` verbs speak `v1` and refuse another. There is no fallback from one to the other. Both are built
by default (cargo features `dialect-v1`, `dialect-legacy`).

### Container image

`start.sh` runs the towers as host processes (fast dev loop: rebuild with cargo,
no image rebuild). This repo also ships a **`Dockerfile`** that builds a runtime
image carrying both binaries (`sumo-ca` + `sumo-hub`) — the packaging seam for
running the towers in Docker.

```sh
docker build -t sumo-towers .          # both tower binaries in one image
docker run … sumo-towers sumo-ca       # Tower 1
docker run … sumo-towers sumo-hub      # Tower 2
```

The towers are 12-factor (bind / `DATABASE_URL` / key paths are env vars; key
material auto-generates on first run), so the image needs only those env + a
Postgres to point at.

**The composed, runnable stack** — both towers + the workshop minter + Postgres
(one instance per tower) + minio, pulled-and-run with nothing else on the host —
lives in a separate deployment repo. It submodules this repo,
builds + publishes this image in CI, and owns the compose + `towers-up.sh`. That's
the stack `sumo-autoloader` supervises for its pull-and-run delivery.

## License

Apache-2.0. See [LICENSE](LICENSE).
