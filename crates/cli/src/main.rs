//! `sumo-provision` — tester / operator CLI for the provisioning towers.
//!
//! `hub` drives Tower 2 (software): publish artifacts, fetch blobs. `ca` drives
//! Tower 1 (identity): health today, enrollment as Tower 1 grows. Both build on
//! the reusable `client` library, so anything embedding the towers shares the
//! same access layer.

mod unit;
mod vhsm;

use std::io::Write;
use std::path::PathBuf;

use clap::parser::ValueSource;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use client::{IdentityClient, SoftwareClient, TowerClient};
use wire::ContentHash;

#[derive(Parser, Debug)]
#[command(name = "sumo-provision", version, about)]
struct Cli {
    /// Skip TLS cert verification for the device SOVD endpoint (dev/interim until
    /// the device's .local SAN + mDNS land).
    #[arg(long, env = "SUMO_INSECURE", global = true)]
    insecure: bool,
    /// Pin this CA root (PEM file) to verify the device's TLS cert against the
    /// tower identity root — the verifying alternative to `--insecure` (e.g. the
    /// `device-identity-root.pem` from `ca ca-cert`). Unset = unchanged: skip-verify
    /// when `--insecure`, else system roots.
    #[arg(long, env = "SUMO_CACERT", global = true, value_name = "PATH")]
    cacert: Option<PathBuf>,
    /// The SOVD tree to speak to the device: `legacy` (the original flat tree)
    /// or `v1` (the ISO 17978-3 tree; the node is discovered first). Never
    /// a fallback from one to the other. Default: the build's default (`legacy`
    /// when built with it).
    #[arg(
        long,
        env = "SUMO_SOVD_DIALECT",
        global = true,
        value_name = "DIALECT",
        default_value_t = orchestrator::Dialect::default()
    )]
    dialect: orchestrator::Dialect,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Talk to Tower 2 (software): publish artifacts, fetch blobs.
    Hub(HubArgs),
    /// Talk to Tower 1 (identity).
    Ca(CaArgs),
    /// Talk to a rig over SOVD.
    Rig(RigArgs),
    /// Inspect and update a unit over SOVD /v1; it states its own identity and target.
    Unit(unit::UnitArgs),
}

#[derive(Args, Debug)]
struct HubArgs {
    /// Base URL of Tower 2.
    #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
    url: String,
    #[command(subcommand)]
    cmd: HubCmd,
}

#[derive(Subcommand, Debug)]
enum HubCmd {
    /// Probe health + version.
    Ping,
    /// Publish a file as an artifact (encrypt-once, content-addressed).
    Publish {
        /// File to publish.
        file: PathBuf,
    },
    /// Fetch a blob by its outer hash.
    Get {
        /// The outer hash (`sha256:…`).
        hash: String,
        /// Write to this file instead of stdout.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Show a channel's target state — its desired vehicle tree (Tower 2 only,
    /// no rig).
    Channel {
        /// Channel name (e.g. `bleeding`).
        name: String,
        /// Narrow to this device when the channel serves several (e.g. `rig`).
        #[arg(long)]
        device: Option<String>,
        /// Narrow to this architecture when the channel serves several (e.g. `arm64`).
        #[arg(long)]
        architecture: Option<String>,
        /// Emit the tree as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct CaArgs {
    /// Base URL of Tower 1.
    #[arg(long, env = "SUMO_CA_URL", default_value = "http://localhost:8080")]
    url: String,
    #[command(subcommand)]
    cmd: CaCmd,
}

#[derive(Subcommand, Debug)]
enum CaCmd {
    /// Probe health + version.
    Ping,
    /// Register (or update) a device in the identity roster.
    Register {
        /// Stable device id (e.g. a VIN or rig name).
        id: String,
        /// Device model / type (e.g. `managed-hpc`).
        #[arg(long)]
        model: Option<String>,
        /// File with the device's public key / CSR.
        #[arg(long)]
        pubkey_file: Option<PathBuf>,
    },
    /// List the device roster.
    Devices,
    /// Show one device by id.
    Device {
        /// Device id.
        id: String,
    },
    /// Enroll one of a registered device's key slots: submit its CSR (DER
    /// PKCS#10). `device-decrypt` records the pubkey (no cert); a cert-bearing
    /// slot (`tls-identity`, …) gets a leaf back, stored in Tower 1.
    Enroll {
        /// Device id (register it first).
        id: String,
        /// Which key slot the CSR is for.
        #[arg(long, default_value = "device-decrypt")]
        key_id: String,
        /// CSR file for that slot (DER PKCS#10) — e.g. captured from the rig's
        /// `…/operations/x-csr/executions`.
        #[arg(long)]
        csr: PathBuf,
        /// Write the issued certificate PEM here (default: stdout). Ignored for
        /// `device-decrypt` (no cert).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint a device's HSM trust-anchor keystore SUIT (sw-authority = Tower 2's
    /// signer). Install it on the rig with `rig install-keystore`.
    MintKeystore {
        /// Device id (register + enroll it first, so it has a pubkey).
        id: String,
        /// Tower 2 base URL — to fetch the sw-authority signer pubkey.
        #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
        hub_url: String,
        /// Write the keystore SUIT here (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Fetch the identity-root CA certificate (PEM) — the fleet trust anchor a
    /// node pins to verify a peer's `tls-identity` leaf. Ship it in the policy
    /// partition's `roots/` as `device-identity-root.pem`.
    CaCert {
        /// Write the PEM here (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Export the tower root trust anchors as named PEMs (identity-root.pem,
    /// delegation-root.pem) so offboard tooling can fetch-and-pin them once.
    TrustBundle {
        /// Directory to write the `<anchor>-root.pem` files into (created if
        /// absent).
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate a vHSM bootstrap token for a guest: the raw 32-byte token
    /// (goes into the guest's firmware bank as `vhsm-bootstrap.token`) plus
    /// the daemon-side `bootstrap.yaml` entry carrying only its SHA-256. The
    /// guest exchanges the token for its CWT cert via the daemon's in-box
    /// ENROLL — the common first-boot path.
    VhsmBootstrapToken {
        /// Principal name (cert subject) the token will authorise.
        #[arg(long)]
        vm_id: String,
        /// Output path for the raw 32-byte token (binary). Required — it
        /// can't be reconstructed from the hash.
        #[arg(long)]
        token_out: PathBuf,
        /// Output path for the YAML fragment. If omitted, writes to stdout.
        #[arg(long)]
        state_out: Option<PathBuf>,
        /// Emit a complete standalone `bootstrap.yaml` document instead of a
        /// fragment (first-time provisioning).
        #[arg(long, default_value = "false")]
        standalone: bool,
    },
    /// Mint a vHSM v3 CWT cert off-box, signed by a local ecu-signing key —
    /// for pre-provisioning ahead of deployment, cert rotation without
    /// re-ENROLL, or test fixtures. The `aud` claim and layout come from the
    /// shared `vhsm-proto` contract the daemon validates against.
    VhsmMintCwt {
        /// Path to the ecu-signing private key (COSE_Key CBOR, EC2 P-256).
        #[arg(long)]
        signing_key: PathBuf,
        /// Principal name (cert subject; the CWT's `sub` claim).
        #[arg(long)]
        vm_id: String,
        /// Issuer string for the `iss` claim. Informational on the daemon side.
        #[arg(long, default_value = "device-vhsm-tool")]
        issuer: String,
        /// Path to the guest's identity pubkey (COSE_Key CBOR, EC2 P-256);
        /// bound via the `cnf` claim.
        #[arg(long)]
        cnf_pub: PathBuf,
        /// Cert lifetime in seconds (default 1 year).
        #[arg(long, default_value = "31536000")]
        lifetime_secs: u64,
        /// Output path for the signed CWT (raw bytes).
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Args, Debug)]
struct RigArgs {
    /// Base URL of the rig's SOVD endpoint.
    #[arg(long, env = "SUMO_RIG_URL", default_value = "http://localhost:4000")]
    url: String,
    #[command(subcommand)]
    cmd: RigCmd,
}

#[derive(Subcommand, Debug)]
enum RigCmd {
    /// Read the rig's observed state (the vehicle tree). (replaced by `unit status`)
    State {
        /// Emit the tree as JSON (e.g. to capture a release).
        #[arg(long)]
        json: bool,
    },
    /// Diff the rig against a desired release — a tree JSON file or a Tower 2 channel.
    Diff {
        /// Desired tree from a JSON file `{ "entities": { … } }`.
        #[arg(long, conflicts_with = "channel")]
        release: Option<PathBuf>,
        /// Desired tree from a Tower 2 channel (e.g. `bleeding`).
        #[arg(long, required_unless_present = "release")]
        channel: Option<String>,
        /// Narrow `--channel` to this device when it serves several.
        #[arg(long, conflicts_with = "release")]
        device: Option<String>,
        /// Narrow `--channel` to this architecture when it serves several.
        #[arg(long, conflicts_with = "release")]
        architecture: Option<String>,
        /// Tower 2 base URL (used with `--channel`).
        #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
        hub_url: String,
        /// Show the delta flash plan (ship vs reuse-from-active-bank) instead of
        /// the plain diff — i.e. the parts that must actually be shipped.
        #[arg(long)]
        plan: bool,
    },
    /// Plan how to bring the rig to a channel's desired state: the ship-set
    /// resolved against Tower 2 (read-only — does not flash). (replaced by `unit plan`)
    Apply {
        #[command(flatten)]
        sel: ChannelSel,
        /// Tower 2 base URL.
        #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
        hub_url: String,
        /// Emit the plan as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Assemble the flash bundle (signed envelopes + payloads) for a device —
    /// dry by default; `--execute` flashes the rig over SOVD (destructive).
    Flash {
        #[command(flatten)]
        sel: ChannelSel,
        /// Tower 2 base URL.
        #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
        hub_url: String,
        /// Tower 1 base URL.
        #[arg(long, env = "SUMO_CA_URL", default_value = "http://localhost:8080")]
        ca_url: String,
        #[command(flatten)]
        auth: AuthArgs,
        /// Flash only this component (e.g. `rt`) — for a singleshot component that
        /// must flash in its own transaction (the no-mix guard). Omit for all.
        #[arg(long)]
        only: Option<String>,
        /// Actually flash the rig over SOVD (destructive). Without it, dry.
        #[arg(long)]
        execute: bool,
        /// Emit the bundle / result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Plan + run the campaign to bring the rig to a channel's target state:
    /// groups the ship-set by update-mode into ordered transactions (each
    /// singleshot component its own step, then the banked group), reports the
    /// plan, and with `--execute` runs the steps in order. (replaced by `unit update`)
    Campaign {
        #[command(flatten)]
        sel: ChannelSel,
        /// Tower 2 base URL.
        #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
        hub_url: String,
        /// Tower 1 base URL.
        #[arg(long, env = "SUMO_CA_URL", default_value = "http://localhost:8080")]
        ca_url: String,
        #[command(flatten)]
        auth: AuthArgs,
        /// Actually run the campaign (destructive). Without it, just report the plan.
        #[arg(long)]
        execute: bool,
        /// Leave each banked step in trial instead of auto-committing it once the
        /// system is healthy — for a manual verdict (`./commit.sh` / `rig commit`).
        #[arg(long)]
        no_commit: bool,
        /// Restrict the campaign to a single component (bare id, e.g. `host`).
        /// Phased-provisioning primitive: an unprovisioned device runs only the
        /// Tier-1 provisioning MM (no VM slots), so `--only host`, reboot into
        /// the full MM, then re-run without --only for rt + vms.
        #[arg(long)]
        only: Option<String>,
    },
    /// Commit a staged update once its trial boot is healthy.
    ///
    /// On the `/v1` tree this is the node verdict: it commits the node's whole
    /// open trial, not only this component's update.
    Commit {
        /// Component to commit (e.g. `vm1`).
        #[arg(long)]
        component: String,
        /// The update id returned by `rig flash --execute`.
        #[arg(long)]
        update: String,
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Roll a staged update back.
    ///
    /// On the `/v1` tree this is the node verdict: it rolls back the node's
    /// whole open trial, not only this component's update.
    Rollback {
        /// Component to roll back.
        #[arg(long)]
        component: String,
        /// The update id returned by `rig flash --execute`.
        #[arg(long)]
        update: String,
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Commit the whole node's in-trial set in ONE verdict — the update session
    /// is the commit unit, never a single component. Use this after a
    /// node-reboot update (banked VMs): the device commits every component
    /// currently in trial, resolved from NV (no per-component update id needed).
    /// (replaced by `unit commit`)
    CommitTrials {
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Roll the whole node's in-trial set back in ONE verdict — see `commit-trials`.
    /// (replaced by `unit rollback`)
    RollbackTrials {
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Reset a component so it boots its staged (trial) bank. `rig flash` already
    /// resets after staging; use this to re-issue the reboot for a staged update.
    Reset {
        /// Component to reset.
        #[arg(long)]
        component: String,
        /// The update id returned by `rig flash --execute`.
        #[arg(long)]
        update: String,
        #[command(flatten)]
        auth: AuthArgs,
    },
    /// Install a minted HSM trust-anchor keystore SUIT on the rig — the device
    /// bootstrap; flash this before firmware on a factory-reset rig.
    InstallKeystore {
        /// The keystore SUIT file (from `ca mint-keystore`).
        #[arg(long)]
        suit: PathBuf,
        /// Tower 2 base URL — for the firmware signer pubkey (the validator anchor).
        #[arg(long, env = "SUMO_HUB_URL", default_value = "http://localhost:8081")]
        hub_url: String,
        #[command(flatten)]
        auth: AuthArgs,
    },
}

/// A channel-target selector for the rig commands: the channel, plus the
/// optional `(device, architecture)` narrowing for a channel that serves several
/// targets (the resolution selector — Tower 2 migration `0007`). Omit both to
/// resolve the channel's single target.
#[derive(Args, Debug)]
struct ChannelSel {
    /// Desired state from a Tower 2 channel (e.g. `bleeding`).
    #[arg(long)]
    channel: String,
    /// Narrow to this device when the channel serves several (e.g. `rig`).
    #[arg(long)]
    device: Option<String>,
    /// Narrow to this architecture when the channel serves several (e.g. `arm64`).
    #[arg(long)]
    architecture: Option<String>,
}

impl ChannelSel {
    fn target(&self) -> orchestrator::ChannelTarget {
        orchestrator::ChannelTarget {
            channel: self.channel.clone(),
            device: self.device.clone(),
            architecture: self.architecture.clone(),
            vehicle_release_id: None,
            tree_hash: None,
        }
    }
}

/// Auth for the SOVD flash wire: a device id (the token `aud` + envelope
/// recipient) and either a bearer JWT or minter creds to mint one.
#[derive(Args, Debug)]
struct AuthArgs {
    /// Device id (instance) in the Tower 1 roster — the envelope recipient +
    /// token `aud`. Distinct from the channel selector's `--device` (the device
    /// class, e.g. rig/emulated).
    #[arg(long)]
    device_id: String,
    #[command(flatten)]
    token: TokenArgs,
}

/// The SOVD bearer: a JWT, or minter creds to mint one.
#[derive(Args, Debug)]
struct TokenArgs {
    /// SOVD bearer JWT (skip minting).
    #[arg(long, env = "SOVD_TOKEN")]
    token: Option<String>,
    /// `sovd-token-helper` base URL — mint a JWT when `--token` is absent.
    #[arg(long, env = "SOVD_MINTER_URL")]
    minter_url: Option<String>,
    /// Operator bearer token for the minter.
    #[arg(long, env = "SOVD_MINTER_OPERATOR_TOKEN")]
    operator_token: Option<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Surface the flash engine's progress (per-payload upload size/time/throughput,
    // staging, reset, commit) on stderr. Quiet by default for everything else;
    // override with RUST_LOG (e.g. `RUST_LOG=info` or `=debug` for more detail).
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new("warn,sumo_sovd_flash_engine=info,orchestrator=info")
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .without_time()
        .with_target(false)
        .init();

    let (cli, dialect_given) = parse_cli(std::env::args_os()).unwrap_or_else(|e| e.exit());
    // Read the pinned CA root (PEM) once, up front, so a bad `--cacert` path fails
    // clearly before any work. `None` threads down as the unchanged (skip-verify /
    // system-roots) behaviour. The CLI owns the bytes; callees borrow `.as_deref()`.
    let ca_cert_pem: Option<Vec<u8>> = match &cli.cacert {
        Some(path) => Some(
            std::fs::read(path)
                .map_err(|e| anyhow::anyhow!("reading --cacert {}: {e}", path.display()))?,
        ),
        None => None,
    };
    match cli.command {
        Command::Hub(args) => run_hub(args).await,
        Command::Ca(args) => run_ca(args).await,
        Command::Rig(args) => {
            run_rig(args, cli.dialect, cli.insecure, ca_cert_pem.as_deref()).await
        }
        Command::Unit(args) => {
            let dialect = unit::dialect(cli.dialect, dialect_given)?;
            unit::run(args, dialect, cli.insecure, ca_cert_pem.as_deref()).await
        }
    }
}

/// Parse the command line, and tell whether `--dialect` / `SUMO_SOVD_DIALECT`
/// was given (not the default) — the `unit` verbs default to `/v1` otherwise.
fn parse_cli<I, T>(args: I) -> Result<(Cli, bool), clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = Cli::command().try_get_matches_from(args)?;
    let given = matches.value_source("dialect") != Some(ValueSource::DefaultValue);
    let cli = Cli::from_arg_matches(&matches).map_err(|e| e.format(&mut Cli::command()))?;
    Ok((cli, given))
}

async fn run_hub(args: HubArgs) -> anyhow::Result<()> {
    let hub = SoftwareClient::new(&args.url);
    match args.cmd {
        HubCmd::Ping => ping(hub.tower(), &args.url).await?,
        HubCmd::Publish { file } => {
            let bytes = std::fs::read(&file)?;
            let aref = hub.publish_artifact(&bytes).await?;
            println!("inner {}", aref.inner);
            println!("outer {}", aref.outer);
            println!("size  {}", aref.size);
        }
        HubCmd::Get { hash, out } => {
            let outer: ContentHash = hash
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid hash: {hash}"))?;
            let bytes = hub
                .get_blob(&outer)
                .await?
                .ok_or_else(|| anyhow::anyhow!("no blob {outer}"))?;
            match out {
                Some(path) => {
                    std::fs::write(&path, &bytes)?;
                    eprintln!("wrote {} bytes to {}", bytes.len(), path.display());
                }
                None => std::io::stdout().write_all(&bytes)?,
            }
        }
        HubCmd::Channel {
            name,
            device,
            architecture,
            json,
        } => {
            let tree = hub
                .channel_target_tree(&name, device.as_deref(), architecture.as_deref())
                .await?
                .ok_or_else(|| anyhow::anyhow!("channel '{name}' not found on {}", args.url))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&tree)?);
            } else {
                print_tree(&tree);
            }
        }
    }
    Ok(())
}

async fn run_ca(args: CaArgs) -> anyhow::Result<()> {
    let ca = IdentityClient::new(&args.url);
    match args.cmd {
        CaCmd::Ping => ping(ca.tower(), &args.url).await?,
        CaCmd::Register {
            id,
            model,
            pubkey_file,
        } => {
            let pubkey = match pubkey_file {
                Some(p) => Some(std::fs::read_to_string(&p)?.trim().to_string()),
                None => None,
            };
            let dev = ca
                .register_device(&wire::RegisterDevice { id, model, pubkey })
                .await?;
            print_device(&dev);
        }
        CaCmd::Devices => {
            let devices = ca.list_devices().await?;
            if devices.is_empty() {
                println!("(no devices registered)");
            } else {
                for d in &devices {
                    println!(
                        "{:<20} {:<14} {}",
                        d.id,
                        d.model.as_deref().unwrap_or("-"),
                        d.status
                    );
                }
            }
        }
        CaCmd::Device { id } => {
            let dev = ca
                .get_device(&id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("device '{id}' not registered"))?;
            print_device(&dev);
        }
        CaCmd::Enroll {
            id,
            key_id,
            csr,
            out,
        } => {
            let csr_der = std::fs::read(&csr)?;
            let resp = ca.enroll(&id, &key_id, &csr_der).await?;
            match (&resp.certificate_pem, &out) {
                (Some(pem), Some(p)) => {
                    std::fs::write(p, pem.as_bytes())?;
                    eprintln!("wrote device cert to {}", p.display());
                }
                (Some(pem), None) => print!("{pem}"),
                (None, _) => {} // device-decrypt: registration, no cert
            }
            match (&resp.serial, &resp.not_after) {
                (Some(serial), Some(na)) => eprintln!(
                    "enrolled '{}' key '{}' — cert serial {serial} (expires {na})",
                    resp.id, resp.key_id
                ),
                _ => eprintln!(
                    "enrolled '{}' key '{}' (registration, no cert)",
                    resp.id, resp.key_id
                ),
            }
        }
        CaCmd::MintKeystore { id, hub_url, out } => {
            let sw_pubkey = SoftwareClient::new(&hub_url).signer_pubkey().await?;
            let suit = ca.mint_keystore(&id, &hex::encode(sw_pubkey)).await?;
            match &out {
                Some(p) => {
                    std::fs::write(p, &suit)?;
                    eprintln!(
                        "wrote keystore SUIT ({} bytes) to {}",
                        suit.len(),
                        p.display()
                    );
                }
                None => std::io::stdout().write_all(&suit)?,
            }
        }
        CaCmd::CaCert { out } => {
            let pem = ca.ca_cert().await?;
            match &out {
                Some(p) => {
                    std::fs::write(p, pem.as_bytes())?;
                    eprintln!("wrote identity-root CA cert to {}", p.display());
                }
                None => print!("{pem}"),
            }
        }
        CaCmd::TrustBundle { out } => {
            let bundle = ca.trust_bundle().await?;
            std::fs::create_dir_all(&out)?;
            let mut written = Vec::new();
            for (name, pem) in &bundle.anchors {
                let path = out.join(format!("{name}-root.pem"));
                std::fs::write(&path, pem.as_bytes())?;
                written.push(path);
            }
            eprintln!(
                "wrote {} trust anchor(s) to {}:",
                written.len(),
                out.display()
            );
            for p in &written {
                eprintln!("  {}", p.display());
            }
        }
        CaCmd::VhsmBootstrapToken {
            vm_id,
            token_out,
            state_out,
            standalone,
        } => {
            let token = vhsm::generate_token();
            let sha = vhsm::token_sha256_hex(&token);

            // Raw token: restrictive perms while it sits on the operator's
            // machine. Best-effort; a chmod failure warns, not aborts.
            std::fs::write(&token_out, token)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                if let Err(e) =
                    std::fs::set_permissions(&token_out, std::fs::Permissions::from_mode(0o600))
                {
                    eprintln!(
                        "warning: failed to set 0600 on {}: {e}",
                        token_out.display()
                    );
                }
            }
            eprintln!(
                "wrote bootstrap token ({}B) to {}",
                token.len(),
                token_out.display()
            );

            let yaml = if standalone {
                vhsm::bootstrap_yaml_document(&vm_id, &sha)
            } else {
                vhsm::bootstrap_yaml_fragment(&vm_id, &sha)
            };
            match state_out {
                Some(p) => {
                    std::fs::write(&p, &yaml)?;
                    eprintln!(
                        "wrote {} for vm_id={vm_id} ({} bytes) to {}",
                        if standalone {
                            "bootstrap.yaml"
                        } else {
                            "yaml fragment"
                        },
                        yaml.len(),
                        p.display(),
                    );
                }
                None => print!("{yaml}"),
            }
        }
        CaCmd::VhsmMintCwt {
            signing_key,
            vm_id,
            issuer,
            cnf_pub,
            lifetime_secs,
            output,
        } => {
            use std::time::{SystemTime, UNIX_EPOCH};
            use sumo_offboard::CoseKey;

            let signer_bytes = std::fs::read(&signing_key)?;
            let signer_cose = CoseKey::from_cose_key_bytes(&signer_bytes)?;
            let signer_sk = signer_cose.to_p256_signing_key()?;

            let cnf_bytes = std::fs::read(&cnf_pub)?;
            let cnf_cose = CoseKey::from_cose_key_bytes(&cnf_bytes)?;
            let (x, y) = cnf_cose.ec2_public_xy()?;

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|e| anyhow::anyhow!("system time before epoch: {e}"))?
                .as_secs();
            let validity = vhsm::ValidityWindow::from_now(now_unix, lifetime_secs);

            let cwt = vhsm::mint_cwt(&signer_sk, &vm_id, &issuer, &x, &y, validity)?;
            std::fs::write(&output, &cwt)?;
            eprintln!(
                "wrote CWT cert ({} bytes) for vm_id={vm_id} to {}",
                cwt.len(),
                output.display(),
            );
            eprintln!(
                "  issuer={issuer}  iat={}  exp={}",
                validity.iat, validity.exp
            );
        }
    }
    Ok(())
}

fn print_device(d: &wire::Device) {
    println!("id      {}", d.id);
    if let Some(m) = &d.model {
        println!("model   {m}");
    }
    println!("status  {}", d.status);
    println!("pubkey  {}", d.pubkey.as_deref().unwrap_or("(none)"));
}

async fn run_rig(
    args: RigArgs,
    dialect: orchestrator::Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> anyhow::Result<()> {
    match args.cmd {
        RigCmd::State { json } => {
            let observed =
                orchestrator::read_rig_state(&args.url, dialect, insecure, ca_cert_pem).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&observed)?);
            } else {
                print_tree(&observed);
            }
        }
        RigCmd::Diff {
            release,
            channel,
            device,
            architecture,
            hub_url,
            plan,
        } => {
            let observed =
                orchestrator::read_rig_state(&args.url, dialect, insecure, ca_cert_pem).await?;
            let desired = match (release, channel) {
                (Some(path), _) => serde_json::from_reader(std::fs::File::open(&path)?)?,
                (None, Some(name)) => SoftwareClient::new(&hub_url)
                    .channel_target_tree(&name, device.as_deref(), architecture.as_deref())
                    .await?
                    .ok_or_else(|| anyhow::anyhow!("channel '{name}' not found on {hub_url}"))?,
                (None, None) => unreachable!("clap requires --release or --channel"),
            };
            for component in desired.entities.keys() {
                orchestrator::ensure_readable(&observed, component)?;
            }
            if plan {
                print_plan(&wire::flash_plan(&observed, &desired));
            } else {
                print_diff(&wire::diff(&observed, &desired), &observed, &desired);
            }
        }
        RigCmd::Apply { sel, hub_url, json } => {
            let plan = orchestrator::apply_plan(
                &args.url,
                &hub_url,
                &sel.target(),
                None,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                print_apply(&plan);
            }
        }
        RigCmd::Flash {
            sel,
            hub_url,
            ca_url,
            auth,
            only,
            execute,
            json,
        } => {
            let target = sel.target();
            // `--only` is a single bare component id on the CLI; the orchestrator
            // takes an allowlist (`None` = whole L1), so wrap it as a 1-element slice.
            let only_vec: Option<Vec<&str>> = only.as_deref().map(|o| vec![o]);
            let only_slice = only_vec.as_deref();
            if execute {
                let token = rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?;
                let result = orchestrator::flash_execute(
                    &args.url,
                    &hub_url,
                    &ca_url,
                    &target,
                    &auth.device_id,
                    only_slice,
                    false, // `rig flash`: respect each component's declared reset_kind
                    token,
                    dialect,
                    insecure,
                    ca_cert_pem,
                )
                .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&result)?);
                } else {
                    print_flash_result(&result, true);
                }
            } else {
                let bundle = orchestrator::flash_bundle(
                    &args.url,
                    &hub_url,
                    &ca_url,
                    &target,
                    &auth.device_id,
                    only_slice,
                    dialect,
                    insecure,
                    ca_cert_pem,
                )
                .await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&bundle)?);
                } else {
                    print_bundle(&bundle);
                }
            }
        }
        RigCmd::Campaign {
            sel,
            hub_url,
            ca_url,
            auth,
            execute,
            no_commit,
            only,
        } => {
            let target = sel.target();
            // `--only` is a single bare component id on the CLI; the orchestrator
            // takes an allowlist (`None` = whole L1), so wrap it as a 1-element slice.
            let only_vec: Option<Vec<&str>> = only.as_deref().map(|o| vec![o]);
            let plan = orchestrator::apply_plan(
                &args.url,
                &hub_url,
                &target,
                only_vec.as_deref(),
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            if plan.assessment.outcome == wire::AssessmentOutcome::Deferred
                && only
                    .as_deref()
                    .is_none_or(|id| plan.assessment.components.iter().any(|c| c == id))
            {
                anyhow::bail!(
                    "campaign deferred: desired component(s) {:?} are not advertised by the device",
                    plan.assessment.components
                );
            }
            let shipping: Vec<&orchestrator::ComponentApply> = plan
                .components
                .iter()
                .filter(|c| !c.ship.is_empty() && only.as_deref().is_none_or(|id| id == c.entity))
                .collect();
            if !campaign_has_work(&plan, only.as_deref()) {
                println!(
                    "up to date — nothing to flash for channel '{}'",
                    sel.channel
                );
                return Ok(());
            }
            let admin_only = shipping.is_empty();
            let renamed: Vec<&str> = plan
                .components
                .iter()
                .filter(|c| c.renamed_from.is_some())
                .filter(|c| only.as_deref().is_none_or(|id| id == c.entity))
                .map(|c| c.entity.as_str())
                .collect();
            let (drift_notice, drift_campaign) =
                no_ship_drift_wording(&renamed, &plan.assessment.components);
            if admin_only {
                println!("{drift_notice}");
            }
            // Singleshot (irreversible) components each flash in their own
            // transaction; banked (reversible trial) ones flash together. Singleshot
            // first — its node reboot must not interrupt a banked trial.
            let (singleshot, banked): (Vec<&orchestrator::ComponentApply>, Vec<_>) = shipping
                .into_iter()
                .partition(|c| c.supports_rollback == Some(false));
            if admin_only {
                println!("{drift_campaign}");
            } else {
                print_campaign(&sel.channel, &auth.device_id, &singleshot, &banked);
            }
            if !execute {
                println!("\n(plan only — re-run with --execute to run the campaign)");
                return Ok(());
            }
            // Run the campaign over the shared engine (`run_campaign`): each
            // singleshot alone, then the banked group, with per-step health-gating
            // (`CameUp`) and — unless --no-commit — a per-step commit so the chain
            // builds on a committed baseline; an unhealthy step rolls back its trial
            // and aborts. The grouping + health + commit loop is now the engine's,
            // shared with the onboard / campaign drivers (the rig's per-step token
            // re-mints across the reboots).
            let results = orchestrator::campaign_execute(
                &args.url,
                &hub_url,
                &ca_url,
                &target,
                &auth.device_id,
                no_commit,
                rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?,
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
                "\ncampaign complete — {}",
                if no_commit {
                    "banked components in trial; commit when healthy (./commit.sh)."
                } else {
                    "each healthy step committed."
                }
            );
        }
        RigCmd::Commit {
            component,
            update,
            auth,
        } => {
            let token = rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?;
            let status = orchestrator::flash_commit(
                &args.url,
                &component,
                &update,
                token,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            println!("{component} committed → {status}");
        }
        RigCmd::Rollback {
            component,
            update,
            auth,
        } => {
            let token = rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?;
            let status = orchestrator::flash_rollback(
                &args.url,
                &component,
                &update,
                token,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            println!("{component} rolled back → {status}");
        }
        RigCmd::CommitTrials { auth } => {
            let token = rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?;
            orchestrator::flash_commit_trials(&args.url, token, dialect, insecure, ca_cert_pem)
                .await?;
            println!("node trials committed (the update session is the commit unit)");
        }
        RigCmd::RollbackTrials { auth } => {
            let token = rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?;
            orchestrator::flash_rollback_trials(&args.url, token, dialect, insecure, ca_cert_pem)
                .await?;
            println!("node trials rolled back");
        }
        RigCmd::Reset {
            component,
            update,
            auth,
        } => {
            let token = rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?;
            let status = orchestrator::flash_reset(
                &args.url,
                &component,
                &update,
                token,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            println!("{component} reset → {status}");
        }
        RigCmd::InstallKeystore {
            suit,
            hub_url,
            auth,
        } => {
            let token = rig_token(&auth, &args.url, dialect, insecure, ca_cert_pem)?;
            let suit_bytes = std::fs::read(&suit)?;
            let trust_anchor = SoftwareClient::new(&hub_url).signer_pubkey().await?;
            let result = orchestrator::flash_keystore(
                &args.url,
                suit_bytes,
                trust_anchor,
                token,
                dialect,
                insecure,
                ca_cert_pem,
            )
            .await?;
            for c in &result.components {
                println!("hsm keystore → {}", c.state);
            }
            println!(
                "keystore installed — the rig now trusts Tower 2's signer; flash firmware next."
            );
        }
    }
    Ok(())
}

/// Build the SOVD bearer source for the flash engine: a fixed `--token` if given,
/// else a per-device JWT minted on demand from `sovd-token-helper`
/// (`--minter-url` + `--operator-token`). Errors if neither is supplied — every
/// op that reaches here mutates the device and the device enforces auth.
fn rig_token(
    auth: &AuthArgs,
    rig_url: &str,
    dialect: orchestrator::Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> anyhow::Result<orchestrator::RigToken> {
    sovd_token(
        &auth.token,
        &auth.device_id,
        rig_url,
        dialect,
        insecure,
        ca_cert_pem,
    )
}

/// [`rig_token`] from the token inputs alone; `who` names the device in the
/// unauthenticated warning.
fn sovd_token(
    auth: &TokenArgs,
    who: &str,
    rig_url: &str,
    dialect: orchestrator::Dialect,
    insecure: bool,
    ca_cert_pem: Option<&[u8]>,
) -> anyhow::Result<orchestrator::RigToken> {
    if let Some(t) = &auth.token {
        return Ok(orchestrator::RigToken::fixed(t.clone()));
    }
    if let Some(minter_url) = auth.minter_url.as_deref() {
        let operator_token = auth
            .operator_token
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("--minter-url requires --operator-token"))?;
        return Ok(orchestrator::RigToken::minting(
            minter_url,
            operator_token,
            rig_url,
            None,
            dialect,
            insecure,
            ca_cert_pem.map(|c| c.to_vec()),
        ));
    }
    // No --token and no --minter-url. The device does NOT yet enforce auth on the
    // general SOVD path (only High-consequence routes like reset/factory-reset do
    // — the authorizer isn't wired into `create_router`). So most mutating ops
    // (keystore install, flash, commit) still succeed unauthenticated. Warn loudly
    // and proceed with an empty bearer rather than refusing the operator at the
    // front door: ops on the unenforced path go through; a reset will still 403
    // (correctly — it needs a real `reset:execute` token), which is the signal to
    // supply --token / --minter-url. Matches the example scripts' "auth optional
    // today" note; the token path returns the moment enforcement lands.
    eprintln!(
        "[sumo-provision] WARNING: no --token/--minter-url for device '{}' — \
         connecting UNAUTHENTICATED. Unenforced ops go through; High-consequence \
         ops (reset) will 403. Provide --token <jwt> or --minter-url + \
         --operator-token to authenticate.",
        who
    );
    Ok(orchestrator::RigToken::fixed(String::new()))
}

fn print_tree(tree: &wire::Tree) {
    for (path, e) in &tree.entities {
        let ver = e
            .version
            .as_deref()
            .map(|v| format!(" — {v}"))
            .unwrap_or_default();
        println!("{path}  [{}]{ver}", e.kind);
        if let Some(reason) = &e.unreadable {
            println!("    (unreadable: {reason})");
        } else if e.parts.is_empty() {
            println!("    (no signed manifest)");
        }
        for p in &e.parts {
            println!("    {:<16} {}", p.id, p.content);
        }
    }
}

fn print_diff(d: &wire::TreeDiff, observed: &wire::Tree, desired: &wire::Tree) {
    if d.is_empty() {
        println!("up to date — nothing to flash");
        return;
    }
    for e in &d.entities_added {
        println!("+ entity {e}");
    }
    for e in &d.entities_removed {
        println!("- entity {e}");
    }
    for c in &d.parts {
        let sym = match c.change {
            wire::Change::Added => '+',
            wire::Change::Removed => '-',
            wire::Change::Changed => '~',
        };
        println!("{sym} {}  {} [{}]", c.entity, c.part, c.kind);
    }
    for e in &d.renamed {
        println!("{}", rename_line(e, observed, desired));
    }
}

/// One renamed entity: the release name the unit shows → the target's.
fn rename_line(path: &str, observed: &wire::Tree, desired: &wire::Tree) -> String {
    let shown = observed
        .entities
        .get(path)
        .and_then(|e| e.installed_label.as_deref())
        .unwrap_or_default();
    let want = desired
        .entities
        .get(path)
        .and_then(|e| e.version.as_deref())
        .unwrap_or_default();
    format!("{path}: release name {shown} → {want}")
}

fn print_plan(plan: &wire::FlashPlan) {
    if plan.is_noop() {
        println!("up to date — every part already in the active bank");
        return;
    }
    let (mut ship, mut reuse) = (0, 0);
    for p in &plan.parts {
        match p.plan {
            wire::PartPlan::Ship => {
                ship += 1;
                println!(
                    "↑ ship   {} {} [{}]  {}",
                    p.entity, p.part, p.kind, p.content
                );
            }
            wire::PartPlan::Reuse => reuse += 1,
        }
    }
    println!("\n{ship} to ship from Tower 2, {reuse} reused bank-to-bank on-device");
}

fn print_apply(plan: &orchestrator::ApplyPlan) {
    if plan.is_noop() {
        println!(
            "up to date — nothing to ship for channel '{}'",
            plan.channel
        );
        return;
    }
    for c in &plan.components {
        println!("{}", apply_line(c));
        for s in &c.ship {
            match &s.blob {
                Some(b) => println!("  ↑ {:<14} {}  ({})", s.part, s.content, human_size(b.size)),
                None => println!("  ✗ {:<14} {}  — NOT in Tower 2", s.part, s.content),
            }
        }
    }
    let missing = plan.missing();
    let ship_total: usize = plan.components.iter().map(|c| c.ship.len()).sum();
    print!(
        "\n{ship_total} part(s) to ship, {} total",
        human_size(plan.ship_bytes())
    );
    if missing.is_empty() {
        println!();
    } else {
        println!(" — {} unservable (not in Tower 2)", missing.len());
    }
    println!(
        "flash (per component): SOVD open_update → upload manifest + parts → prepare → execute → commit"
    );
    println!("(read-only plan; `rig flash` assembles the signed envelopes)");
}

/// One component's apply summary, naming a release name change when there is one.
fn apply_line(c: &orchestrator::ComponentApply) -> String {
    let ver = c
        .version
        .as_deref()
        .map(|v| format!(" {v}"))
        .unwrap_or_default();
    let rename = c
        .renamed_from
        .as_deref()
        .map(|from| format!(", release name {from} →{ver}"))
        .unwrap_or_default();
    format!(
        "{}{}  — ship {}, reuse {}{rename}",
        c.entity,
        ver,
        c.ship.len(),
        c.reuse
    )
}

fn print_bundle(b: &orchestrator::FlashBundle) {
    if b.components.is_empty() {
        println!("up to date — nothing to flash for channel '{}'", b.channel);
        return;
    }
    println!(
        "flash bundle for device '{}' (channel '{}'):",
        b.device, b.channel
    );
    let mut total = 0u64;
    for c in &b.components {
        println!(
            "  {} — signed envelope {}, {} payload(s):",
            c.entity,
            human_size(c.envelope_bytes as u64),
            c.payloads.len()
        );
        for p in &c.payloads {
            println!("    {:<14} {}  ({})", p.uri, p.outer, human_size(p.size));
            total += p.size;
        }
    }
    println!(
        "\n{} component(s), {} of payloads to upload",
        b.components.len(),
        human_size(total)
    );
    println!(
        "would flash (per component): SOVD open_update → upload manifest + payloads → prepare → execute → commit"
    );
    println!("(dry run — no rig flash; the live flash authenticates to SOVD with a sovd-token-helper JWT)");
}

fn print_flash_result(r: &orchestrator::FlashResult, trial_hint: bool) {
    if r.components.is_empty() {
        println!("nothing flashed — up to date for channel '{}'", r.channel);
        return;
    }
    println!("flashed device '{}' (channel '{}'):", r.device, r.channel);
    for c in &r.components {
        let id = c.update_id.as_deref().unwrap_or("-");
        println!("  {:<8} {:<12} update {}", c.entity, c.state, id);
    }
    // Banked components sit in a trial awaiting a verdict; singleshot ones come back
    // `Committed`. Show the manual-verdict hint only when the caller won't finalize
    // for us (`rig flash --execute`, or `campaign --no-commit`) — the auto-commit
    // campaign reports its own commit, so the hint would contradict it.
    let in_trial = |s: &str| matches!(s, "Staged" | "AwaitingSystemReboot" | "Activated");
    if trial_hint && r.components.iter().any(|c| in_trial(&c.state)) {
        println!(
            "\nin trial — the rig rebooted into the staged bank. When healthy, finalize:\n  ./commit.sh   (or `rig rollback …` to revert)"
        );
    }
}

/// The campaign wording when nothing ships: `(notice, campaign line)`. Names a
/// release name change as such when renames are the only work, keeps the
/// administrative/removal wording otherwise, and mentions both when both apply.
fn no_ship_drift_wording(renamed: &[&str], components: &[String]) -> (String, String) {
    let other = components.iter().any(|c| !renamed.contains(&c.as_str()));
    match (renamed.is_empty(), other) {
        (false, false) => (
            "release name change only — signed manifest-only campaign still required".into(),
            format!("Campaign — apply release name change(s) to {renamed:?}"),
        ),
        (false, true) => (
            "administrative/removal drift and release name change(s) — signed campaign still required"
                .into(),
            format!(
                "Campaign — apply administrative/removal and release name change(s) to {components:?}"
            ),
        ),
        (true, _) => (
            "administrative-only or removal drift — signed campaign still required".into(),
            format!("Campaign — apply administrative/removal change(s) to {components:?}"),
        ),
    }
}

fn campaign_has_work(plan: &orchestrator::ApplyPlan, only: Option<&str>) -> bool {
    plan.components
        .iter()
        .any(|c| !c.ship.is_empty() && only.is_none_or(|id| id == c.entity))
        || plan
            .assessment
            .components
            .iter()
            .any(|c| only.is_none_or(|id| id == c))
}

/// Report the campaign plan: the ordered transactions to reach the target state,
/// grouped by update-mode (singleshot components each alone, then the banked group).
fn print_campaign(
    channel: &str,
    device: &str,
    singleshot: &[&orchestrator::ComponentApply],
    banked: &[&orchestrator::ComponentApply],
) {
    let steps = singleshot.len() + usize::from(!banked.is_empty());
    println!("Campaign — bring '{device}' to channel '{channel}' in {steps} step(s):");
    let mut n = 1;
    for c in singleshot {
        println!(
            "  Step {n} (singleshot, irreversible): {} — {} part(s), {} — write-through + node reboot",
            c.entity,
            c.ship.len(),
            human_size(c.ship_bytes())
        );
        n += 1;
    }
    if !banked.is_empty() {
        let names: Vec<&str> = banked.iter().map(|c| c.entity.as_str()).collect();
        let parts: usize = banked.iter().map(|c| c.ship.len()).sum();
        let bytes: u64 = banked.iter().map(|c| c.ship_bytes()).sum();
        println!(
            "  Step {n} (banked, trial): {} — {} part(s), {} — flash → reboot → trial → commit",
            names.join(", "),
            parts,
            human_size(bytes)
        );
    }
}

/// Render a byte count as a short human string (e.g. `1.2 MB`).
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

async fn ping(tower: &TowerClient, url: &str) -> anyhow::Result<()> {
    let healthy = tower.healthy().await?;
    let v = tower.version().await?;
    println!(
        "{url} — {} v{} ({})",
        v.service,
        v.version,
        if healthy { "healthy" } else { "unhealthy" }
    );
    Ok(())
}

#[cfg(test)]
mod campaign_gate_tests {
    use super::*;

    #[test]
    fn administrative_only_drift_reaches_campaign_without_byte_transfer() {
        let mut observed = wire::Tree::default();
        observed.entities.insert(
            "vm1".into(),
            wire::Entity {
                admin_disabled: Some(false),
                ..Default::default()
            },
        );
        let mut desired = wire::Tree::default();
        desired.entities.insert(
            "vm1".into(),
            wire::Entity {
                disabled: true,
                ..Default::default()
            },
        );
        let plan = orchestrator::ApplyPlan {
            assessment: wire::assess_tree(&observed, &desired),
            ..Default::default()
        };
        assert!(campaign_has_work(&plan, None));
        assert!(campaign_has_work(&plan, Some("vm1")));
        assert!(!campaign_has_work(&plan, Some("vm2")));
        desired.entities.get_mut("vm1").unwrap().disabled = false;
        let converged = orchestrator::ApplyPlan {
            assessment: wire::assess_tree(&observed, &desired),
            ..Default::default()
        };
        assert!(!campaign_has_work(&converged, None));
    }

    #[test]
    fn no_ship_drift_wording_names_renames() {
        let all = vec!["vm1".to_string(), "vm2".to_string()];
        assert_eq!(
            no_ship_drift_wording(&["vm1"], &all[..1]),
            (
                "release name change only — signed manifest-only campaign still required".into(),
                "Campaign — apply release name change(s) to [\"vm1\"]".into()
            )
        );
        assert_eq!(
            no_ship_drift_wording(&["vm1"], &all),
            (
                "administrative/removal drift and release name change(s) — signed campaign still required"
                    .into(),
                "Campaign — apply administrative/removal and release name change(s) to [\"vm1\", \"vm2\"]"
                    .into()
            )
        );
        assert_eq!(
            no_ship_drift_wording(&[], &all[1..]),
            (
                "administrative-only or removal drift — signed campaign still required".into(),
                "Campaign — apply administrative/removal change(s) to [\"vm2\"]".into()
            )
        );
    }

    #[test]
    fn rename_lines_name_both_release_names() {
        let mut observed = wire::Tree::default();
        observed.entities.insert(
            "vm1".into(),
            wire::Entity {
                installed_label: Some("1.0".into()),
                ..Default::default()
            },
        );
        let mut desired = wire::Tree::default();
        desired.entities.insert(
            "vm1".into(),
            wire::Entity {
                version: Some("2.0".into()),
                ..Default::default()
            },
        );
        assert_eq!(
            rename_line("vm1", &observed, &desired),
            "vm1: release name 1.0 → 2.0"
        );
        let mut c = orchestrator::ComponentApply {
            entity: "vm1".into(),
            version: Some("2.0".into()),
            ship: vec![],
            reuse: 1,
            supports_rollback: Some(true),
            renamed_from: Some("1.0".into()),
        };
        assert_eq!(
            apply_line(&c),
            "vm1 2.0  — ship 0, reuse 1, release name 1.0 → 2.0"
        );
        c.renamed_from = None;
        assert_eq!(apply_line(&c), "vm1 2.0  — ship 0, reuse 1");
    }
}
