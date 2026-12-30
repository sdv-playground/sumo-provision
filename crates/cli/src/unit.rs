//! `sumo-provision unit …` — the unit verbs: the connection comes from the
//! environment, and the unit states its own identity and update target, so the
//! common case needs no options. Speaks `/v1` only.

use clap::{Args, Subcommand};
use orchestrator::Dialect;

use crate::{campaign_has_work, print_apply, sovd_token, TokenArgs};

#[derive(Args, Debug)]
pub(crate) struct UnitArgs {
    /// Base URL of the unit's SOVD endpoint.
    #[arg(long, env = "SUMO_UNIT_URL", default_value = "http://localhost:4000")]
    url: String,
    #[command(subcommand)]
    cmd: UnitCmd,
}

#[derive(Subcommand, Debug)]
enum UnitCmd {
    /// Show the unit: identity, update target, update state and components.
    Status {
        /// Emit the same as one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Show what an update to a release would do; changes nothing.
    Plan {
        /// The release: a channel name the hub serves.
        release: String,
        #[command(flatten)]
        hub: HubUrl,
    },
    /// Update the unit to a release and commit it once healthy.
    Update {
        /// The release: a channel name the hub serves.
        release: String,
        /// Leave the update in trial for `unit commit` or `unit rollback`.
        #[arg(long)]
        trial: bool,
        /// Update only this component (bare id, e.g. `host`).
        #[arg(long)]
        only: Option<String>,
        #[command(flatten)]
        hub: HubUrl,
        #[command(flatten)]
        ca: CaUrl,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Commit the open trial.
    Commit {
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Roll the open trial back and restart the node.
    Rollback {
        /// Leave the restart the rollback owes for `unit restart`.
        #[arg(long)]
        no_restart: bool,
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Restart the node and wait until it is back.
    Restart {
        #[command(flatten)]
        token: TokenArgs,
    },
    /// Wait until the unit answers.
    Wait,
    /// Provision a factory-fresh unit so it accepts software from the towers;
    /// refused on a unit that is already provisioned.
    Provision {
        #[command(flatten)]
        hub: HubUrl,
        #[command(flatten)]
        ca: CaUrl,
        #[command(flatten)]
        token: TokenArgs,
    },
}

#[derive(Args, Debug)]
struct HubUrl {
    /// Tower 2 base URL.
    #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
    hub_url: String,
}

#[derive(Args, Debug)]
struct CaUrl {
    /// Tower 1 base URL.
    #[arg(long, env = "SUMO_CA_URL", default_value = "http://localhost:8080")]
    ca_url: String,
}

/// The dialect the `unit` verbs speak: `/v1`, also when `--dialect` was not
/// given; an explicit other dialect is refused.
#[cfg(feature = "dialect-v1")]
pub(crate) fn dialect(given: Dialect, explicit: bool) -> anyhow::Result<Dialect> {
    if explicit && given != Dialect::V1 {
        anyhow::bail!(
            "the `unit` verbs speak /v1 only; `--dialect {given}` is for the `rig` verbs"
        );
    }
    Ok(Dialect::V1)
}

/// Without `/v1` in the build, every `unit` verb fails.
#[cfg(not(feature = "dialect-v1"))]
pub(crate) fn dialect(_given: Dialect, _explicit: bool) -> anyhow::Result<Dialect> {
    anyhow::bail!("this build has no /v1 support")
}

pub(crate) async fn run(
    args: UnitArgs,
    dialect: Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> anyhow::Result<()> {
    let url = args.url.as_str();
    let token = |t: &TokenArgs| sovd_token(t, url, url, dialect, insecure, ca_cert_pem);
    match args.cmd {
        UnitCmd::Status { json } => {
            let id = orchestrator::unit_identity(url, dialect, insecure, ca_cert_pem).await?;
            let state =
                orchestrator::node_update_state(url, dialect, insecure, ca_cert_pem).await?;
            let tree = orchestrator::read_rig_state(url, dialect, insecure, ca_cert_pem).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status_json(url, &id, &state, &tree))?
                );
            } else {
                print_status(url, &id, &state, &tree);
            }
        }
        UnitCmd::Plan { release, hub } => {
            let id = orchestrator::unit_identity(url, dialect, insecure, ca_cert_pem).await?;
            let target = release_target(&release, &id)?;
            let plan = orchestrator::apply_plan(
                url,
                &hub.hub_url,
                &target,
                None,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            if campaign_has_work(&plan, None) {
                print_apply(&plan);
            } else {
                println!("nothing to do");
            }
        }
        UnitCmd::Update {
            release,
            trial,
            only,
            hub,
            ca,
            token: t,
        } => {
            let id = orchestrator::unit_identity(url, dialect, insecure, ca_cert_pem).await?;
            let target = release_target(&release, &id)?;
            let device_id = id.identification.ok_or_else(|| {
                anyhow::anyhow!(
                    "the unit states no identification (node document `x-identification`); \
                     use `rig campaign --device-id ..`"
                )
            })?;
            let only_vec: Option<Vec<&str>> = only.as_deref().map(|o| vec![o]);
            let plan = orchestrator::apply_plan(
                url,
                &hub.hub_url,
                &target,
                only_vec.as_deref(),
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            if !campaign_has_work(&plan, only.as_deref()) {
                println!("nothing to do");
                return Ok(());
            }
            print_apply(&plan);
            let results = orchestrator::campaign_execute(
                url,
                &hub.hub_url,
                &ca.ca_url,
                &target,
                &device_id,
                trial,
                token(&t)?,
                dialect,
                insecure,
                ca_cert_pem,
                only_vec.as_deref(),
            )
            .await?;
            for r in &results {
                println!("  {} → {}", r.entity, r.state);
            }
            println!(
                "\nupdate complete — {}",
                if trial {
                    "in trial; `unit commit` or `unit rollback`."
                } else {
                    "committed."
                }
            );
        }
        UnitCmd::Commit { token: t } => {
            orchestrator::flash_commit_trials(url, token(&t)?, dialect, insecure, ca_cert_pem)
                .await?;
            println!("committed");
        }
        UnitCmd::Rollback {
            no_restart,
            token: t,
        } => {
            let outcome = orchestrator::flash_rollback_trials_with(
                url,
                token(&t)?,
                !no_restart,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            println!("{}", rollback_line(&outcome));
        }
        UnitCmd::Restart { token: t } => {
            let r =
                orchestrator::unit_restart(url, token(&t)?, dialect, insecure, ca_cert_pem).await?;
            println!(
                "restarted: boot id {} -> {}",
                r.boot_id_before, r.boot_id_after
            );
        }
        UnitCmd::Wait => {
            let state = orchestrator::unit_wait(url, None, dialect, insecure, ca_cert_pem).await?;
            println!("phase: {}", state.phase);
        }
        UnitCmd::Provision { hub, ca, token: t } => {
            let p = orchestrator::unit_provision(
                url,
                &ca.ca_url,
                &hub.hub_url,
                token(&t)?,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            print_provision(&p);
        }
    }
    Ok(())
}

/// The hub target for `release`: the channel, narrowed to the unit's own update
/// target, verbatim.
fn release_target(
    release: &str,
    id: &orchestrator::UnitIdentity,
) -> anyhow::Result<orchestrator::ChannelTarget> {
    let t = id.update_target.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "the unit states no update target (node configuration `update_target`); \
             use `rig campaign --device .. --architecture ..`"
        )
    })?;
    Ok(orchestrator::ChannelTarget {
        device: Some(t.device.clone()),
        architecture: Some(t.architecture.clone()),
        ..orchestrator::ChannelTarget::channel(release)
    })
}

fn rollback_line(o: &orchestrator::RollbackOutcome) -> &'static str {
    if o.restarted {
        "rolled back; node restarted"
    } else if o.restart_owed {
        "rolled back; restart owed, session open (run `unit restart`)"
    } else {
        "rolled back; nothing owed"
    }
}

fn print_provision(p: &orchestrator::ProvisionOutcome) {
    println!("identification: {}", p.identification);
    println!("registered at the CA, device-decrypt enrolled, key store minted and installed");
    println!(
        "restarted: boot id {} -> {}",
        p.boot_id_before, p.boot_id_after
    );
    println!("provisioned");
}

/// The restart reason, shown only while the node owes a restart.
fn restart_reason(state: &orchestrator::NodeUpdateState) -> Option<&str> {
    (state.phase == "RebootPending")
        .then_some(state.reboot_reason.as_deref())
        .flatten()
}

fn print_status(
    url: &str,
    id: &orchestrator::UnitIdentity,
    state: &orchestrator::NodeUpdateState,
    tree: &wire::Tree,
) {
    let or_dash = |v: Option<&str>| v.unwrap_or("-").to_string();
    println!("url: {url}");
    println!("identification: {}", or_dash(id.identification.as_deref()));
    match &id.update_target {
        Some(t) => println!("update target: {} / {}", t.device, t.architecture),
        None => println!("update target: -"),
    }
    println!("boot id: {}", or_dash(state.node_boot_id.as_deref()));
    println!("phase: {}", state.phase);
    if let Some(reason) = restart_reason(state) {
        println!("restart reason: {reason}");
    }
    println!(
        "members: {}",
        if state.components.is_empty() {
            "-".to_string()
        } else {
            state.components.join(", ")
        }
    );
    for (path, e) in &tree.entities {
        if let Some(reason) = &e.unreadable {
            println!("{path}  unreadable: {reason}");
            continue;
        }
        println!(
            "{path}  label {}  version {}",
            or_dash(e.installed_label.as_deref()),
            or_dash(e.version.as_deref())
        );
    }
}

fn status_json(
    url: &str,
    id: &orchestrator::UnitIdentity,
    state: &orchestrator::NodeUpdateState,
    tree: &wire::Tree,
) -> serde_json::Value {
    let components: Vec<serde_json::Value> = tree
        .entities
        .iter()
        .map(|(path, e)| {
            serde_json::json!({
                "id": path,
                "installed_label": e.installed_label,
                "version": e.version,
                "unreadable": e.unreadable,
            })
        })
        .collect();
    serde_json::json!({
        "url": url,
        "identification": id.identification,
        "update_target": id.update_target,
        "boot_id": state.node_boot_id,
        "phase": state.phase,
        "restart_reason": restart_reason(state),
        "members": state.components,
        "components": components,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::{parse_cli, Cli, Command, RigCmd};

    /// The env the parser reads; tests set it one at a time.
    static ENV: Mutex<()> = Mutex::new(());
    const VARS: [&str; 8] = [
        "SUMO_UNIT_URL",
        "SUMO_SOVD_DIALECT",
        "SUMO_HUB_URL",
        "SUMO_CA_URL",
        "SOVD_TOKEN",
        "SOVD_MINTER_URL",
        "SOVD_MINTER_OPERATOR_TOKEN",
        "SUMO_RIG_URL",
    ];

    fn parse_env(env: &[(&str, &str)], args: &[&str]) -> Result<(Cli, bool), clap::Error> {
        let _guard = ENV.lock().unwrap_or_else(|e| e.into_inner());
        for k in VARS {
            std::env::remove_var(k);
        }
        for (k, v) in env {
            std::env::set_var(k, v);
        }
        let parsed = parse_cli(std::iter::once("sumo-provision").chain(args.iter().copied()));
        for (k, _) in env {
            std::env::remove_var(k);
        }
        parsed
    }

    fn unit(args: &[&str]) -> UnitArgs {
        unit_env(&[], args)
    }

    fn unit_env(env: &[(&str, &str)], args: &[&str]) -> UnitArgs {
        match parse_env(env, args).expect("parses").0.command {
            Command::Unit(u) => u,
            other => panic!("not a unit verb: {other:?}"),
        }
    }

    #[test]
    fn every_verb_parses_in_its_shortest_form() {
        let u = unit(&["unit", "status"]);
        assert_eq!(u.url, "http://localhost:4000");
        assert!(matches!(u.cmd, UnitCmd::Status { json: false }));
        match unit(&["unit", "plan", "stable"]).cmd {
            UnitCmd::Plan { release, hub } => {
                assert_eq!(release, "stable");
                assert_eq!(hub.hub_url, "http://localhost:8081");
            }
            other => panic!("{other:?}"),
        }
        match unit(&["unit", "update", "stable"]).cmd {
            UnitCmd::Update {
                release,
                trial,
                only,
                hub,
                ca,
                token,
            } => {
                assert_eq!(release, "stable");
                assert!(!trial);
                assert_eq!(only, None);
                assert_eq!(hub.hub_url, "http://localhost:8081");
                assert_eq!(ca.ca_url, "http://localhost:8080");
                assert_eq!(token.token, None);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            unit(&["unit", "commit"]).cmd,
            UnitCmd::Commit { .. }
        ));
        assert!(matches!(
            unit(&["unit", "rollback"]).cmd,
            UnitCmd::Rollback {
                no_restart: false,
                ..
            }
        ));
        assert!(matches!(
            unit(&["unit", "restart"]).cmd,
            UnitCmd::Restart { .. }
        ));
        assert!(matches!(unit(&["unit", "wait"]).cmd, UnitCmd::Wait));
        match unit(&["unit", "provision"]).cmd {
            UnitCmd::Provision { hub, ca, token } => {
                assert_eq!(hub.hub_url, "http://localhost:8081");
                assert_eq!(ca.ca_url, "http://localhost:8080");
                assert_eq!(token.token, None);
                assert_eq!(token.minter_url, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn every_option_parses() {
        let u = unit(&["unit", "--url", "https://u:4443", "status", "--json"]);
        assert_eq!(u.url, "https://u:4443");
        assert!(matches!(u.cmd, UnitCmd::Status { json: true }));
        match unit(&["unit", "plan", "stable", "--hub-url", "http://h"]).cmd {
            UnitCmd::Plan { hub, .. } => assert_eq!(hub.hub_url, "http://h"),
            other => panic!("{other:?}"),
        }
        match unit(&[
            "unit",
            "update",
            "stable",
            "--trial",
            "--only",
            "host",
            "--hub-url",
            "http://h",
            "--ca-url",
            "http://c",
            "--token",
            "jwt",
            "--minter-url",
            "http://m",
            "--operator-token",
            "op",
        ])
        .cmd
        {
            UnitCmd::Update {
                trial,
                only,
                hub,
                ca,
                token,
                ..
            } => {
                assert!(trial);
                assert_eq!(only.as_deref(), Some("host"));
                assert_eq!(hub.hub_url, "http://h");
                assert_eq!(ca.ca_url, "http://c");
                assert_eq!(token.token.as_deref(), Some("jwt"));
                assert_eq!(token.minter_url.as_deref(), Some("http://m"));
                assert_eq!(token.operator_token.as_deref(), Some("op"));
            }
            other => panic!("{other:?}"),
        }
        match unit(&["unit", "commit", "--token", "jwt"]).cmd {
            UnitCmd::Commit { token } => assert_eq!(token.token.as_deref(), Some("jwt")),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            unit(&["unit", "rollback", "--no-restart"]).cmd,
            UnitCmd::Rollback {
                no_restart: true,
                ..
            }
        ));
        match unit(&["unit", "restart", "--minter-url", "http://m"]).cmd {
            UnitCmd::Restart { token } => assert_eq!(token.minter_url.as_deref(), Some("http://m")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unit_verbs_take_no_device_id_and_update_needs_a_release() {
        assert!(parse_env(&[], &["unit", "commit", "--device-id", "d"]).is_err());
        assert!(parse_env(&[], &["unit", "update"]).is_err());
        assert!(parse_env(&[], &["unit", "plan"]).is_err());
    }

    #[test]
    fn url_and_token_come_from_the_environment() {
        let u = unit_env(
            &[("SUMO_UNIT_URL", "https://u:4443"), ("SOVD_TOKEN", "jwt")],
            &["unit", "commit"],
        );
        assert_eq!(u.url, "https://u:4443");
        match u.cmd {
            UnitCmd::Commit { token } => assert_eq!(token.token.as_deref(), Some("jwt")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn provision_takes_its_connection_from_the_environment_and_nothing_else() {
        let u = unit_env(
            &[
                ("SUMO_UNIT_URL", "http://u:4000"),
                ("SUMO_CA_URL", "http://c"),
                ("SUMO_HUB_URL", "http://h"),
            ],
            &["unit", "provision"],
        );
        assert_eq!(u.url, "http://u:4000");
        match u.cmd {
            UnitCmd::Provision { hub, ca, .. } => {
                assert_eq!(hub.hub_url, "http://h");
                assert_eq!(ca.ca_url, "http://c");
            }
            other => panic!("{other:?}"),
        }
        assert!(parse_env(&[], &["unit", "provision", "unit-7"]).is_err());
        assert!(parse_env(&[], &["unit", "provision", "--device-id", "d"]).is_err());
    }

    #[test]
    fn rig_verbs_still_require_device_id() {
        assert!(parse_env(&[], &["rig", "commit-trials"]).is_err());
        assert!(parse_env(&[], &["rig", "campaign", "--channel", "c"]).is_err());
        let (cli, _) = parse_env(&[], &["rig", "commit-trials", "--device-id", "d"]).unwrap();
        match cli.command {
            Command::Rig(r) => match r.cmd {
                RigCmd::CommitTrials { auth } => assert_eq!(auth.device_id, "d"),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn dialect_is_given_only_when_set() {
        assert!(!parse_env(&[], &["unit", "status"]).unwrap().1);
        assert!(!parse_env(&[], &["rig", "state"]).unwrap().1);
        let explicit = parse_env(
            &[],
            &[
                "--dialect",
                Dialect::default().to_string().as_str(),
                "unit",
                "status",
            ],
        );
        assert!(explicit.unwrap().1);
        let from_env = parse_env(
            &[("SUMO_SOVD_DIALECT", Dialect::default().to_string().as_str())],
            &["unit", "status"],
        );
        assert!(from_env.unwrap().1);
    }

    #[cfg(feature = "dialect-v1")]
    #[test]
    fn unit_speaks_v1_unless_another_dialect_is_given() {
        let (cli, given) = parse_env(&[], &["unit", "status"]).unwrap();
        assert_eq!(dialect(cli.dialect, given).unwrap(), Dialect::V1);
        let (cli, given) = parse_env(&[], &["unit", "--dialect", "v1", "status"]).unwrap();
        assert_eq!(dialect(cli.dialect, given).unwrap(), Dialect::V1);
    }

    #[cfg(all(feature = "dialect-v1", feature = "dialect-legacy"))]
    #[test]
    fn unit_refuses_an_explicit_legacy_dialect_and_rig_keeps_it() {
        let (cli, given) = parse_env(&[], &["--dialect", "legacy", "unit", "status"]).unwrap();
        let err = dialect(cli.dialect, given).unwrap_err().to_string();
        assert!(err.contains("/v1 only"), "{err}");
        let (cli, given) =
            parse_env(&[("SUMO_SOVD_DIALECT", "legacy")], &["unit", "wait"]).unwrap();
        assert!(dialect(cli.dialect, given).is_err());
        // `rig` is unaffected: the default is the build's.
        let (cli, _) = parse_env(&[], &["rig", "state"]).unwrap();
        assert_eq!(cli.dialect, Dialect::Legacy);
        let (cli, _) = parse_env(&[], &["--dialect", "legacy", "rig", "state"]).unwrap();
        assert_eq!(cli.dialect, Dialect::Legacy);
    }

    #[cfg(not(feature = "dialect-v1"))]
    #[test]
    fn unit_without_v1_in_the_build_parses_and_fails() {
        let (cli, given) = parse_env(&[], &["unit", "status"]).unwrap();
        let err = dialect(cli.dialect, given).unwrap_err().to_string();
        assert_eq!(err, "this build has no /v1 support");
    }

    #[test]
    fn rollback_lines_name_what_is_owed() {
        let line = |restart_owed, restarted| {
            rollback_line(&orchestrator::RollbackOutcome {
                restart_owed,
                restarted,
            })
        };
        assert_eq!(line(false, true), "rolled back; node restarted");
        assert_eq!(line(false, false), "rolled back; nothing owed");
        assert_eq!(
            line(true, false),
            "rolled back; restart owed, session open (run `unit restart`)"
        );
    }

    #[test]
    fn no_update_target_names_the_rig_verb() {
        let err = release_target("stable", &orchestrator::UnitIdentity::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("states no update target"), "{err}");
        let id = orchestrator::UnitIdentity {
            identification: None,
            update_target: Some(orchestrator::UpdateTarget {
                device: "dev".into(),
                architecture: "arm64".into(),
            }),
        };
        let t = release_target("stable", &id).unwrap();
        assert_eq!(t.channel, "stable");
        assert_eq!(t.device.as_deref(), Some("dev"));
        assert_eq!(t.architecture.as_deref(), Some("arm64"));
    }
}
