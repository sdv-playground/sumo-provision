# Conformance suite

Proves the rules of [`update-behaviour.md`](../../update-behaviour.md) end to
end against a unit. Each test gets its own fresh unit, provisioned unless the
test is about provisioning, changes it only by running the `sumo-provision`
binary, and judges it only by its own reads of the unit over SOVD `/v1` — the
witnesses of §9 — never by the tool's output. Of the tool's run it uses only
the exit code. The suite sends the unit nothing but GETs.

Its own crate with its own workspace and lockfile: not a member of the root
workspace, so `cargo test --workspace` at the root does not build or run it.

## The tests

| Test | Rule | Expected reads |
|---|---|---|
| `install` | §4, §5, rule 9, §7 | fresh → base: content and labels of base on all four members, one restart, phase `Idle` |
| `nothing_to_do` | §3, rules 1 and 5 | on base, update to base: exit 0, no restart, every read unchanged |
| `rename_only` | §3, §8, §5 | on next, update to next-renamed: new labels on `alpha`/`beta`, same digests, no restart, `Idle` |
| `mixed` | §8, rules 7 and 9 | on base, update to mixed: `alpha` content and label, `beta` label only, one restart, `Idle` |
| `trial_left_open` | §6, §7 | on base, next `--trial`: phase `Trial` for `alpha`/`beta`, running next; a new update exits non-zero and changes no read |
| `rollback` | §7, rule 4, §10 | on base, next `--trial`, `unit rollback`: content and labels of base, `Idle`, one restart for the rollback |
| `trial_survives_power_loss` | rule 6, §6, §7 | on base, next `--trial`, power loss: still `Trial` for the same members, running next; `unit commit` → `Idle` on next |
| `provision` | §5, §9 | fresh, not provisioned, `unit provision`: exit 0, provisioned, one restart, same identification |
| `provision_refused_when_provisioned` | rule 1, §9 | provisioned, `unit provision`: exit non-zero, no restart, every read unchanged |
| `rollback_without_restart` | §10, §7, §9 | on base, next `--trial`, `unit rollback --no-restart`: exit 0, no restart, `RebootPending` with reason `rollback` for `alpha`/`beta`, showing base; `unit restart` → one restart, `Idle` on base |
| `rollback_owed_restart_refuses_new_update` | §4, §7, §10 | as above up to the rollback; update to next exits non-zero, no restart, every read unchanged |
| `rollback_owed_restart_survives_power_loss` | §10, rule 4, §7 | as above up to the rollback, then power loss: the boot is the owed restart, `Idle` on base |
| `commit_after_trial` | §7, §5 | on base, next `--trial`, `unit commit`: exit 0, no restart, `Idle` on next |
| `rename_rollback` | §7, §8 | on next, next-renamed `--trial`: no restart, `Trial` for `alpha`/`beta` showing the new labels; `unit rollback`: exit 0, no restart, `Idle` at once on next's content and labels |
| `mixed_rollback` | §7, §8, §10 | on base, mixed `--trial`: one restart, `Trial` for `alpha`/`beta`; `unit rollback`: exit 0, one restart, `Idle`, content and labels of base on every member |

A test whose expectation the real system does not meet keeps the expectation
as the document states it and is marked `#[ignore = "deviation: …"]`. Run
those with `--include-ignored` to see the reads that show the deviation.

The unit reads (all GETs, `<node>` discovered from `/v1/components`):

| Witness | Read |
|---|---|
| content and label per member | `/v1/components/<node>/subcomponents/<member>/data/x-ota-installed-manifest`: `files[].{path,sha256}`, `identity.version` |
| update state | `/v1/components/<node>/data/x-update-state`: `phase`, `components`, `reboot_reason` |
| restarts | `/v1/components/<node>/status/x-boot-id`, polled every 25 ms while the tool runs; restarts = boot id changes |
| identification | `/v1/components/<node>`: `x-identification` |
| provisioned | `/v1/components/<node>/subcomponents/hsm/data/keys`: `provisioned` |
| update target | `/v1/components/<node>/data/x-ota-update-target` |

## Run it locally (reference target)

With `SUITE_UNIT_URL` unset the suite starts everything itself: the two towers
(once per run, shared by the tests), one reference node per test, each on a
free port, with temporary directories and uniquely named databases that are
removed again, also when a test fails.

Build the tool, the towers and the reference node (the reference node is
`conformance/reference-node` in the machine manager repository, tag `v0.1.54`):

```sh
# in this repository
cargo build -p cli -p identity-tower -p software-tower
# in the machine manager repository
git checkout --detach v0.1.54
cargo build -p reference-node
```

A Postgres server the suite may create databases on — the repository's compose
file serves one:

```sh
docker compose up -d postgres
```

Run the suite:

```sh
cd conformance/suite
export SUITE_CLI=$ROOT/target/debug/sumo-provision
export SUITE_CA_BIN=$ROOT/target/debug/sumo-ca
export SUITE_HUB_BIN=$ROOT/target/debug/sumo-hub
export SUITE_REFERENCE_NODE=$MANAGER/target/debug/reference-node
export SUITE_DATABASE_URL=postgres://sumo:dev-only-not-secret@localhost:5432/postgres
cargo test -- --nocapture                    # deviations are skipped
cargo test -- --nocapture --include-ignored  # deviations too
```

`$ROOT` is this repository, `$MANAGER` the machine manager checkout (adjust
for `CARGO_TARGET_DIR`). Each test prints a summary line:
`[suite] <test>: pass, restarts per tool run [..], <seconds>`.

Without these variables every test is skipped with a message naming what is
missing. With `SUITE_REQUIRE` set (any value) a missing variable fails the test
instead.

## In CI

The workflow `.github/workflows/conformance.yml` runs the suite on every pull
request and push to `main`: it builds the tool and the towers, the reference
node from the machine manager repository at the tag in its
`REFERENCE_NODE_TAG` (`v0.1.54`), starts Postgres as a service, and runs
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and
`cargo test -- --nocapture` here with `SUITE_REQUIRE=1`, so a skipped test is
a failed run.

## Parameters

| Variable | Meaning |
|---|---|
| `SUITE_CLI` | the `sumo-provision` binary |
| `SUITE_REFERENCE_NODE` | the `reference-node` binary |
| `SUITE_CA_BIN`, `SUITE_HUB_BIN` | the `sumo-ca` and `sumo-hub` binaries |
| `SUITE_DATABASE_URL` | a Postgres server URL with create-database rights; the database in its path is only used to connect |
| `SUITE_REQUIRE` | set: a missing target fails the test instead of skipping it |
| `SUITE_UNIT_URL`, `SUITE_HUB_URL`, `SUITE_CA_URL` | a unit and towers already running (hardware target) |
| `SUITE_RELEASE_BASE`, `SUITE_RELEASE_NEXT`, `SUITE_RELEASE_NEXT_RENAMED`, `SUITE_RELEASE_MIXED` | the hardware target's release names |

The hardware target is not available yet: with `SUITE_UNIT_URL` set the suite
fails with a message saying so. A target serves two hooks (`target::Target`):
`power_loss()` and `make_release()`. The reference target makes each release
when a test needs it, with content and labels unique to the test: the hub
keeps one label per component content, so publishing next-renamed relabels
next, and mixed relabels base's `beta`.

## Provisioning

A fresh reference node accepts no software until its key store holds the
hub's software authority. `reference::provision` runs
`sumo-provision unit provision` (connection from `SUMO_UNIT_URL`,
`SUMO_CA_URL`, `SUMO_HUB_URL`), which reads the node's certificate request,
registers and enrolls it at the CA, mints the key store and installs it; the
install restarts the node. The suite expects exit 0 and exactly one restart,
then reads that the node states itself provisioned.
