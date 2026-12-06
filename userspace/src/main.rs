use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use safepkg_audit::{ensure_parent_dir, AuditReport, WorkspaceSnapshot};
use safepkg_core::{Config, EnvSanitizer, ExecutionPlan, PackageManager, CURRENT_SCHEMA_VERSION};
use safepkg_proxy::{start_proxy_with_policy, start_uds_proxy, ProxyEvent, ProxyPolicy};
use safepkg_sandbox::{
    landlock::landlock_abi_version, probe_bwrap_userns, run_internal_init,
    seccomp::is_seccomp_supported, which_bwrap, DriverKind, SandboxConfig,
};
use safepkg_shim::{
    default_shim_dir, install_shims, is_shim_dir_on_path, resolve_real_binary, uninstall_shims,
    DEFAULT_SHIM_COMMANDS,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tokio::sync::watch;

#[derive(Parser, Debug)]
#[command(name = "safepkg")]
#[command(author = "SafePkg Contributors")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Zero-trust unprivileged dynamic containment sandbox for package managers")]
struct Cli {
    #[command(subcommand)]
    subcommand: Option<Subcommands>,

    /// Run with offline air-gapped network isolation (no network access)
    #[arg(long, global = true)]
    offline: bool,

    /// Profile to use ('strict' or 'permissive')
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Override project directory root (defaults to current directory)
    #[arg(long, global = true)]
    project_dir: Option<PathBuf>,

    /// Preview sandbox command and arguments without executing
    #[arg(long, global = true)]
    dry_run: bool,

    /// Disable automatic two-phase fetch/build splitting
    #[arg(long, global = true)]
    single_phase: bool,

    /// Allow git/API dependencies on github.com and api.github.com
    #[arg(long, global = true)]
    allow_git_deps: bool,

    /// Allow Landlock+seccomp fallback when unprivileged user namespaces are blocked
    #[arg(long, global = true)]
    fallback_lsm: bool,

    /// Fail with non-zero exit code if any network or workspace policy violation occurs
    #[arg(long, global = true)]
    fail_on_violation: bool,

    /// Write structured JSON audit report to path
    #[arg(long, global = true)]
    report_json: Option<PathBuf>,

    /// Write SARIF 2.1.0 security report to path
    #[arg(long, global = true)]
    sarif: Option<PathBuf>,

    /// Learning/audit mode: disables fail-fast and emits a minimal .safepkg.toml template
    #[arg(long, global = true)]
    audit: bool,

    /// Override execution timeout in seconds (0 = unlimited)
    #[arg(long, global = true)]
    timeout: Option<u64>,

    /// Explicitly allow an extra environment variable inside the sandbox
    #[arg(long = "allow-env", global = true)]
    allow_env: Vec<String>,

    /// Target command to execute inside sandbox (e.g. npm install)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum Subcommands {
    /// Verify environment, bubblewrap namespaces, Landlock ABI, and seccomp support
    Verify,
    /// Inspect environment variables and show which are stripped vs preserved
    CheckEnv,
    /// Generate a default .safepkg.toml configuration file
    InitConfig,
    /// Manage transparent PATH shims for package managers
    Shim {
        #[command(subcommand)]
        action: ShimAction,
    },
}

#[derive(Subcommand, Debug)]
enum ShimAction {
    /// Install PATH shims in ~/.local/share/safepkg/shims
    Install,
    /// Remove installed PATH shims
    Uninstall,
    /// Inspect shim status and PATH precedence
    Status,
}

struct TempRunDir {
    path: PathBuf,
}

impl TempRunDir {
    fn create() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!(
            "safepkg_run_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("Failed creating temp runtime dir {:?}", dir))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        Ok(Self { path: dir })
    }
}

impl Drop for TempRunDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();

    // CRITICAL: --internal-init MUST execute BEFORE any Tokio runtime/threads start
    // so fork() for the loopback->UDS relay is single-threaded and async-signal-safe.
    if raw_args.get(1).map(|s| s.as_str()) == Some("--internal-init") {
        if let Err(err) = run_internal_init(&raw_args[2..]) {
            eprintln!("safepkg internal-init error: {:#}", err);
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    // Check if invoked via a transparent PATH shim symlink (e.g. `npm` -> `safepkg`)
    let invoked_name = raw_args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("safepkg")
        .to_string();

    if invoked_name != "safepkg" {
        return dispatch_via_shim(&invoked_name, &raw_args[1..]);
    }

    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed initializing async runtime: {:#}", err);
            return ExitCode::from(1);
        }
    };

    match rt.block_on(async_main(cli)) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("safepkg error: {:#}", err);
            ExitCode::from(1)
        }
    }
}

fn dispatch_via_shim(invoked_name: &str, args: &[String]) -> ExitCode {
    let shim_dir = default_shim_dir().ok();
    let Some(real_bin) = resolve_real_binary(invoked_name, shim_dir.as_deref()) else {
        eprintln!(
            "safepkg shim: could not locate real `{}` binary on PATH outside shim directory",
            invoked_name
        );
        return ExitCode::from(127);
    };

    // Prevent nested double-sandboxing if invoked from inside an active sandbox
    if std::env::var_os("SAFEPKG_ACTIVE").is_some() {
        match std::process::Command::new(&real_bin).args(args).status() {
            Ok(st) => return ExitCode::from(st.code().unwrap_or(1) as u8),
            Err(err) => {
                eprintln!("safepkg shim exec error for {:?}: {}", real_bin, err);
                return ExitCode::from(1);
            }
        }
    }

    std::env::set_var("SAFEPKG_ACTIVE", "1");

    let mut target_cmd = vec![real_bin.to_string_lossy().to_string()];
    target_cmd.extend(args.iter().cloned());

    let cli = Cli {
        subcommand: None,
        offline: false,
        profile: None,
        project_dir: None,
        dry_run: false,
        single_phase: false,
        allow_git_deps: false,
        fallback_lsm: false,
        fail_on_violation: false,
        report_json: None,
        sarif: None,
        audit: false,
        timeout: None,
        allow_env: Vec::new(),
        command: target_cmd,
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Failed initializing async runtime: {:#}", err);
            return ExitCode::from(1);
        }
    };

    match rt.block_on(async_main(cli)) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("safepkg shim error: {:#}", err);
            ExitCode::from(1)
        }
    }
}

async fn async_main(cli: Cli) -> Result<u8> {
    let project_dir = match &cli.project_dir {
        Some(dir) => dir
            .canonicalize()
            .with_context(|| format!("Invalid project directory path: {:?}", dir))?,
        None => std::env::current_dir().context("Failed to get current working directory")?,
    };

    match &cli.subcommand {
        Some(Subcommands::Verify) => {
            run_verify()?;
            return Ok(0);
        }
        Some(Subcommands::CheckEnv) => {
            run_check_env(&project_dir, &cli)?;
            return Ok(0);
        }
        Some(Subcommands::InitConfig) => {
            run_init_config(&project_dir)?;
            return Ok(0);
        }
        Some(Subcommands::Shim { action }) => {
            run_shim_action(action)?;
            return Ok(0);
        }
        None => {
            if cli.command.is_empty() {
                eprintln!("Usage: safepkg [FLAGS] <COMMAND> [ARGS]...\n");
                eprintln!("Examples:");
                eprintln!("  safepkg npm install");
                eprintln!("  safepkg pip install -r requirements.txt");
                eprintln!("  safepkg --offline cargo build");
                eprintln!("  safepkg shim install");
                eprintln!("  safepkg verify");
                eprintln!("\nRun 'safepkg --help' for all options.");
                return Ok(0);
            }
        }
    }

    run_sandboxed_command(&cli, &project_dir).await
}

fn run_verify() -> Result<()> {
    println!("SafePkg System Diagnostics & Verification");
    println!("=========================================");

    // 1. Bubblewrap & unprivileged userns
    match which_bwrap() {
        Ok(bwrap_path) => {
            let ver = std::process::Command::new(&bwrap_path)
                .arg("--version")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            println!("  [OK] bubblewrap found ({:?}): {}", bwrap_path, ver);

            if probe_bwrap_userns(&bwrap_path) {
                println!("  [OK] Unprivileged user + network namespaces verified.");
            } else {
                println!("  [WARN] Unprivileged user namespaces blocked for bwrap.");
                if let Ok(val) = std::fs::read_to_string(
                    "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
                ) {
                    if val.trim() == "1" {
                        println!("         Detected Ubuntu AppArmor userns restriction (=1).");
                        println!(
                            "         Use --fallback-lsm or configure a bwrap AppArmor profile."
                        );
                    }
                }
            }
        }
        Err(err) => {
            println!("  [WARN] {}", err);
            println!(
                "         Install bubblewrap or use --fallback-lsm for Landlock+seccomp mode."
            );
        }
    }

    // 2. Real Landlock ABI syscall probe
    match landlock_abi_version() {
        Some(abi) => println!("  [OK] Landlock LSM active (ABI v{}).", abi),
        None => println!("  [WARN] Landlock LSM unsupported on running kernel."),
    }

    // 3. Seccomp-BPF support
    if is_seccomp_supported() {
        println!("  [OK] Seccomp-BPF filter mode supported.");
    } else {
        println!("  [WARN] Seccomp-BPF filter mode unavailable.");
    }

    Ok(())
}

fn run_check_env(project_dir: &Path, cli: &Cli) -> Result<()> {
    let mut config = Config::load_with_profile(project_dir, cli.profile.as_deref())?;
    for v in &cli.allow_env {
        config.env.extra_allowed.push(v.clone());
    }
    let sanitizer = EnvSanitizer::from_config(&config.env);

    let all_env: Vec<(String, String)> = std::env::vars().collect();
    let (allowed, stripped) = if config.env.strip_secrets {
        sanitizer.sanitize(all_env)
    } else {
        (all_env, Vec::new())
    };

    println!("SafePkg Environment Sanitization Audit");
    println!("======================================");
    println!(
        "Mode:                     {}",
        if config.env.allowlist_mode {
            "allowlist-first (strict)"
        } else {
            "blocklist (permissive)"
        }
    );
    println!(
        "Total environment vars:   {}",
        allowed.len() + stripped.len()
    );
    println!("Preserved variables:      {}", allowed.len());
    println!("Stripped variables:       {}", stripped.len());

    if !stripped.is_empty() {
        println!("\nSTRIPPED VARIABLES:");
        for key in &stripped {
            println!("  - {}", key);
        }
    }

    println!("\nPRESERVED VARIABLES:");
    for (k, _) in &allowed {
        println!("  - {}", k);
    }

    Ok(())
}

fn run_init_config(project_dir: &Path) -> Result<()> {
    let target_file = project_dir.join(".safepkg.toml");
    if target_file.exists() {
        eprintln!("Configuration file already exists at {:?}", target_file);
        return Ok(());
    }

    let template = format!(
        r#"# SafePkg Project Configuration (.safepkg.toml)
schema_version = {}
profile = "strict"

[network]
# Sever outbound network during build/install script execution
allow_during_build = false
# Enable github.com and api.github.com for git dependencies
allow_git_deps = false
# Require explicit *.domain entries for wildcard subdomains
allow_subdomains = false
# Abort sandbox immediately on first blocked egress attempt
fail_fast_on_violation = true
allowed_ports = [443]
extra_allowed_domains = []

[filesystem]
# Mask sensitive files relative to home or project root
extra_ro_paths = []
extra_rw_paths = []
isolated_cache = false

[env]
strip_secrets = true
allowlist_mode = true
extra_blocked = []
extra_allowed = []

[limits]
timeout_secs = 600
max_memory_mb = 0
max_pids = 256

[audit]
protected_paths = [".git/hooks", ".github/workflows", "src"]
fail_on_protected_write = true
fail_on_unexpected_write = false
"#,
        CURRENT_SCHEMA_VERSION
    );

    std::fs::write(&target_file, template)
        .with_context(|| format!("Failed to create config template at {:?}", target_file))?;

    println!("Created SafePkg configuration at {:?}", target_file);
    Ok(())
}

fn run_shim_action(action: &ShimAction) -> Result<()> {
    let shim_dir = default_shim_dir()?;
    match action {
        ShimAction::Install => {
            let exe = std::env::current_exe().context("Cannot resolve safepkg binary path")?;
            let installed = install_shims(&exe, &shim_dir, DEFAULT_SHIM_COMMANDS)?;
            println!("Installed {} shims in {:?}", installed.len(), shim_dir);
            if !is_shim_dir_on_path(&shim_dir) {
                println!(
                    "\nAdd the shim directory to the front of your PATH:\n  export PATH=\"{}:$PATH\"",
                    shim_dir.display()
                );
            }
        }
        ShimAction::Uninstall => {
            let removed = uninstall_shims(&shim_dir, DEFAULT_SHIM_COMMANDS)?;
            println!("Removed {} shims from {:?}", removed.len(), shim_dir);
        }
        ShimAction::Status => {
            println!("Shim directory: {:?}", shim_dir);
            println!(
                "Active in PATH: {}",
                if is_shim_dir_on_path(&shim_dir) {
                    "yes"
                } else {
                    "no"
                }
            );
            for cmd in DEFAULT_SHIM_COMMANDS {
                let p = shim_dir.join(cmd);
                let state = if std::fs::symlink_metadata(&p).is_ok() {
                    "installed"
                } else {
                    "not installed"
                };
                println!("  - {:8} {}", cmd, state);
            }
        }
    }
    Ok(())
}

async fn run_sandboxed_command(cli: &Cli, project_dir: &Path) -> Result<u8> {
    let mut config = Config::load_with_profile(project_dir, cli.profile.as_deref())?;

    if cli.allow_git_deps {
        config.network.allow_git_deps = true;
    }
    if cli.audit {
        config.network.fail_fast_on_violation = false;
        config.audit.fail_on_protected_write = false;
    }
    if let Some(t) = cli.timeout {
        config.limits.timeout_secs = t;
    }
    for v in &cli.allow_env {
        config.env.extra_allowed.push(v.clone());
    }

    let target_cmd = &cli.command;
    let manager = PackageManager::from_command(&target_cmd[0]);

    // 1. Environment sanitization
    let sanitizer = EnvSanitizer::from_config(&config.env);
    let (mut sanitized_env, stripped_keys) = if config.env.strip_secrets {
        sanitizer.sanitize(std::env::vars())
    } else {
        (std::env::vars().collect(), Vec::new())
    };
    sanitized_env.push(("SAFEPKG_ACTIVE".to_string(), "1".to_string()));

    if !stripped_keys.is_empty() {
        println!(
            "SafePkg: Stripped {} environment variable(s) (e.g. {})",
            stripped_keys.len(),
            stripped_keys
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    // 2. Prepare temp runtime directory & execution plan
    let run_dir = TempRunDir::create()?;
    let wheelhouse_dir = run_dir.path.join("wheelhouse");
    std::fs::create_dir_all(&wheelhouse_dir)?;

    let plan = manager.build_execution_plan(
        target_cmd,
        cli.offline,
        config.network.allow_during_build,
        cli.single_phase,
        Some(&wheelhouse_dir),
    );

    let mut base_sandbox = SandboxConfig::from_config(&config, project_dir);
    base_sandbox.env_vars = sanitized_env;
    base_sandbox.fallback_lsm = cli.fallback_lsm;

    if config.filesystem.isolated_cache {
        let iso_cache = run_dir.path.join("cache");
        std::fs::create_dir_all(&iso_cache)?;
        let iso_str = iso_cache.to_string_lossy().to_string();
        base_sandbox.cache_dirs.push(iso_cache);
        for var in &[
            "NPM_CONFIG_CACHE",
            "PIP_CACHE_DIR",
            "YARN_CACHE_FOLDER",
            "UV_CACHE_DIR",
        ] {
            base_sandbox
                .env_vars
                .push(((*var).to_string(), iso_str.clone()));
        }
    } else {
        let mut mounted_any = false;
        for c in manager.safe_cache_dirs() {
            if c.exists() {
                base_sandbox.cache_dirs.push(c);
                mounted_any = true;
            }
        }
        if !mounted_any {
            for var in &[
                "NPM_CONFIG_CACHE",
                "PIP_CACHE_DIR",
                "YARN_CACHE_FOLDER",
                "UV_CACHE_DIR",
            ] {
                base_sandbox
                    .env_vars
                    .push(((*var).to_string(), "/tmp/.safepkg-cache".to_string()));
            }
        }
    }

    let use_uds = !cli.fallback_lsm
        && which_bwrap()
            .map(|p| probe_bwrap_userns(&p))
            .unwrap_or(false);

    if cli.dry_run {
        match &plan {
            ExecutionPlan::SinglePhase {
                cmd, needs_network, ..
            } => {
                let mut dry_cfg = base_sandbox.clone();
                dry_cfg.allow_network = *needs_network;
                if *needs_network && use_uds {
                    dry_cfg.uds_proxy_socket = Some(run_dir.path.join("proxy.sock"));
                }
                let args = dry_cfg.build_bwrap_args(cmd)?;
                println!("[DRY RUN] SinglePhase (network={}):", needs_network);
                println!("bwrap {}", args.join(" "));
            }
            ExecutionPlan::TwoPhase {
                fetch_cmd,
                build_cmd,
                description,
                ..
            } => {
                println!("[DRY RUN] {}", description);
                let mut p1 = base_sandbox.clone();
                p1.allow_network = true;
                if use_uds {
                    p1.uds_proxy_socket = Some(run_dir.path.join("proxy.sock"));
                }
                let mut p2 = base_sandbox.clone();
                p2.allow_network = false;
                println!(
                    "Phase 1: bwrap {}",
                    p1.build_bwrap_args(fetch_cmd)?.join(" ")
                );
                println!(
                    "Phase 2: bwrap {}",
                    p2.build_bwrap_args(build_cmd)?.join(" ")
                );
            }
        }
        return Ok(0);
    }

    let before_snap = WorkspaceSnapshot::capture(project_dir)?;
    let mut all_events: Vec<ProxyEvent> = Vec::new();
    let aborted_by_policy: bool;
    let timed_out: bool;
    let driver_used: DriverKind;
    let mut final_exit_code: i32;
    let isolation_mode: String;

    match plan {
        ExecutionPlan::SinglePhase {
            cmd,
            needs_network,
            reason,
        } => {
            isolation_mode = if needs_network {
                if use_uds {
                    "single-phase-uds-proxy".to_string()
                } else {
                    "single-phase-tcp-proxy".to_string()
                }
            } else {
                "airgap".to_string()
            };
            println!("SafePkg: {} ({})", isolation_mode, reason);

            let (outcome, events) = execute_phase(
                &base_sandbox,
                &config,
                &cmd,
                needs_network,
                use_uds,
                &run_dir.path.join("proxy.sock"),
                None,
            )
            .await?;

            all_events.extend(events);
            aborted_by_policy = outcome.aborted_by_policy;
            timed_out = outcome.timed_out;
            driver_used = outcome.driver;
            final_exit_code = outcome.status.code().unwrap_or(1);
        }
        ExecutionPlan::TwoPhase {
            fetch_cmd,
            build_cmd,
            uses_wheelhouse,
            description,
        } => {
            isolation_mode = if use_uds {
                "two-phase-uds-airgap".to_string()
            } else {
                "two-phase-tcp-airgap".to_string()
            };
            println!("SafePkg: {}", description);

            let extra_rw = if uses_wheelhouse {
                Some(wheelhouse_dir.clone())
            } else {
                None
            };

            let (p1_outcome, p1_events) = execute_phase(
                &base_sandbox,
                &config,
                &fetch_cmd,
                true,
                use_uds,
                &run_dir.path.join("proxy.sock"),
                extra_rw.clone(),
            )
            .await?;

            all_events.extend(p1_events);
            final_exit_code = p1_outcome.status.code().unwrap_or(1);

            if p1_outcome.status.success() && !p1_outcome.aborted_by_policy && !p1_outcome.timed_out
            {
                println!("SafePkg: Phase 2 executing under complete network air-gap...");
                let (p2_outcome, _) = execute_phase(
                    &base_sandbox,
                    &config,
                    &build_cmd,
                    false,
                    false,
                    &run_dir.path.join("proxy.sock"),
                    extra_rw,
                )
                .await?;
                aborted_by_policy = p2_outcome.aborted_by_policy;
                timed_out = p2_outcome.timed_out;
                driver_used = p2_outcome.driver;
                final_exit_code = p2_outcome.status.code().unwrap_or(1);
            } else {
                aborted_by_policy = p1_outcome.aborted_by_policy;
                timed_out = p1_outcome.timed_out;
                driver_used = p1_outcome.driver;
            }
        }
    }

    // 3. Post-run workspace integrity audit
    let after_snap = WorkspaceSnapshot::capture(project_dir)?;
    let fs_diff = before_snap.diff(&after_snap, &config.audit.protected_paths);

    let blocked_events: Vec<&ProxyEvent> = all_events.iter().filter(|e| !e.allowed).collect();
    if !blocked_events.is_empty() {
        eprintln!("\nSafePkg Security Alert: Blocked outbound attempts:");
        for ev in &blocked_events {
            eprintln!("  - {} {} ({})", ev.method, ev.target, ev.reason);
        }
    }

    if !fs_diff.protected_violations.is_empty() {
        eprintln!("\nSafePkg Workspace Alert: Protected path modifications detected:");
        for v in &fs_diff.protected_violations {
            eprintln!("  - {}", v);
        }
    }

    let unexpected_write_violated = config.audit.fail_on_unexpected_write
        && (!fs_diff.created.is_empty()
            || !fs_diff.modified.is_empty()
            || !fs_diff.deleted.is_empty());

    let protected_write_violated =
        config.audit.fail_on_protected_write && !fs_diff.protected_violations.is_empty();

    let strict_violation_gate = (cli.fail_on_violation || config.network.fail_fast_on_violation)
        && !blocked_events.is_empty();

    let policy_passed = !aborted_by_policy
        && !timed_out
        && !protected_write_violated
        && !unexpected_write_violated
        && !strict_violation_gate;

    let report = AuditReport {
        safepkg_version: env!("CARGO_PKG_VERSION").to_string(),
        command: target_cmd.clone(),
        manager: format!("{:?}", manager),
        driver: format!("{:?}", driver_used),
        isolation_mode,
        stripped_env_keys: stripped_keys,
        network_events: all_events,
        fs_diff,
        aborted_by_policy,
        timed_out,
        exit_code: final_exit_code,
        policy_passed,
    };

    if let Some(ref json_path) = cli.report_json {
        ensure_parent_dir(json_path)?;
        report.write_json(json_path)?;
        println!("SafePkg: Wrote JSON audit report to {:?}", json_path);
    }

    if let Some(ref sarif_path) = cli.sarif {
        ensure_parent_dir(sarif_path)?;
        report.write_sarif(sarif_path)?;
        println!("SafePkg: Wrote SARIF report to {:?}", sarif_path);
    }

    if cli.audit {
        println!("\n# Suggested minimal .safepkg.toml from --audit run:");
        println!("{}", report.generate_minimal_config());
    }

    if !policy_passed && final_exit_code == 0 {
        final_exit_code = 1;
    }

    Ok((final_exit_code & 0xff) as u8)
}

async fn execute_phase(
    base_cfg: &SandboxConfig,
    policy_cfg: &Config,
    cmd: &[String],
    needs_network: bool,
    use_uds: bool,
    uds_path: &Path,
    extra_rw_dir: Option<PathBuf>,
) -> Result<(safepkg_sandbox::ExecutionOutcome, Vec<ProxyEvent>)> {
    let mut phase_cfg = base_cfg.clone();
    phase_cfg.allow_network = needs_network;

    if let Some(rw) = extra_rw_dir {
        phase_cfg.extra_rw_binds.push((rw.clone(), rw));
    }

    let mut proxy_handle = None;
    let (_dummy_tx, dummy_rx) = watch::channel(false);
    let mut abort_rx = dummy_rx;

    if needs_network {
        let proxy_policy = ProxyPolicy {
            allowed_domains: policy_cfg.network.effective_allowed_domains(),
            allow_subdomains: policy_cfg.network.allow_subdomains,
            allowed_ports: policy_cfg.network.allowed_ports.clone(),
            fail_fast_on_violation: policy_cfg.network.fail_fast_on_violation,
        };

        let proxy = if use_uds {
            let h = start_uds_proxy(uds_path, proxy_policy).await?;
            phase_cfg.uds_proxy_socket = Some(uds_path.to_path_buf());
            h
        } else {
            let h = start_proxy_with_policy(proxy_policy).await?;
            phase_cfg.proxy_port = Some(h.port());
            h
        };
        abort_rx = proxy.subscribe_abort();
        proxy_handle = Some(proxy);
    }

    let outcome = phase_cfg.execute_monitored(cmd, abort_rx).await?;
    let events = match proxy_handle {
        Some(proxy) => {
            let evs = proxy.get_events().await;
            proxy.shutdown();
            evs
        }
        None => Vec::new(),
    };

    Ok((outcome, events))
}
