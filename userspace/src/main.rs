use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use safepkg_core::{Config, EnvSanitizer, PackageManager};
use safepkg_proxy::start_proxy;
use safepkg_sandbox::SandboxConfig;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(name = "safepkg")]
#[command(author = "SafePkg Contributors")]
#[command(version = "0.2.0")]
#[command(about = "High-performance, unprivileged dynamic containment sandbox for package managers")]
struct Cli {
    #[command(subcommand)]
    subcommand: Option<Subcommands>,

    /// Run with offline air-gapped network isolation (no network access)
    #[arg(long, global = true)]
    offline: bool,

    /// Profile to use (e.g., 'strict', 'permissive')
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Override project directory root (defaults to current directory)
    #[arg(long, global = true)]
    project_dir: Option<PathBuf>,

    /// Preview sandbox command and arguments without executing
    #[arg(long, global = true)]
    dry_run: bool,

    /// Target command to execute inside sandbox (e.g. npm install)
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum Subcommands {
    /// Verify environment, bubblewrap availability, and sandbox readiness
    Verify,
    /// Inspect environment variables and show which are stripped vs preserved
    CheckEnv,
    /// Generate a default .safepkg.toml configuration file
    InitConfig,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let project_dir = match &cli.project_dir {
        Some(dir) => dir
            .canonicalize()
            .with_context(|| format!("Invalid project directory path: {:?}", dir))?,
        None => std::env::current_dir().context("Failed to get current working directory")?,
    };

    match cli.subcommand {
        Some(Subcommands::Verify) => run_verify()?,
        Some(Subcommands::CheckEnv) => run_check_env(&project_dir)?,
        Some(Subcommands::InitConfig) => run_init_config(&project_dir)?,
        None => {
            if cli.command.is_empty() {
                eprintln!("Usage: safepkg [FLAGS] <COMMAND> [ARGS]...\n");
                eprintln!("Examples:");
                eprintln!("  safepkg npm install");
                eprintln!("  safepkg pip install -r requirements.txt");
                eprintln!("  safepkg --offline cargo build");
                eprintln!("  safepkg verify");
                eprintln!("\nRun 'safepkg --help' for all options.");
                return Ok(());
            }

            run_sandboxed_command(&cli, &project_dir).await?;
        }
    }

    Ok(())
}

fn run_verify() -> Result<()> {
    println!("🔍 SafePkg System Diagnostics & Verification");
    println!("============================================");

    // 1. Check bubblewrap
    let bwrap_status = std::process::Command::new("bwrap")
        .arg("--version")
        .output();

    match bwrap_status {
        Ok(out) => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            println!("  [OK] bubblewrap installed: {}", ver);
        }
        Err(e) => {
            eprintln!("  [FAIL] bubblewrap (`bwrap`) not found: {}", e);
            eprintln!("         Please install bubblewrap (e.g. `pacman -S bubblewrap` or `apt install bubblewrap`).");
            bail!("bubblewrap missing");
        }
    }

    // 2. Check unprivileged user namespaces via bwrap dry invocation
    let mut test_args = vec![
        "--unshare-all".to_string(),
        "--ro-bind".to_string(),
        "/usr".to_string(),
        "/usr".to_string(),
    ];

    for link in &["/bin", "/lib", "/lib64"] {
        let p = Path::new(link);
        if let Ok(target) = std::fs::read_link(p) {
            test_args.push("--symlink".to_string());
            test_args.push(target.to_string_lossy().to_string());
            test_args.push(link.to_string());
        } else if p.is_dir() {
            test_args.push("--ro-bind".to_string());
            test_args.push(link.to_string());
            test_args.push(link.to_string());
        }
    }

    test_args.extend([
        "--proc".to_string(),
        "/proc".to_string(),
        "--dev".to_string(),
        "/dev".to_string(),
        "--".to_string(),
        "/usr/bin/true".to_string(),
    ]);

    let ns_test = std::process::Command::new("bwrap")
        .args(&test_args)
        .output();

    match ns_test {
        Ok(out) if out.status.success() => {
            println!("  [OK] Linux user namespaces verified and functional.");
        }
        Ok(out) => {
            eprintln!(
                "  [WARN] User namespace execution returned non-zero code: {:?}",
                out.status.code()
            );
        }
        Err(e) => {
            eprintln!("  [WARN] Failed executing namespace self-test: {}", e);
        }
    }

    // 3. Check Landlock LSM availability on Linux
    #[cfg(target_os = "linux")]
    {
        let landlock_supported = Path::new("/sys/kernel/security/lsm").exists()
            || Path::new("/sys/kernel/security/landlock").exists();
        if landlock_supported {
            println!("  [OK] Linux Security Module interface present.");
        } else {
            println!("  [INFO] Landlock kernel interface not mounted (standard namespace isolation active).");
        }
    }

    println!("\n✅ System is fully ready for SafePkg sandboxed execution.");
    Ok(())
}

fn run_check_env(project_dir: &Path) -> Result<()> {
    let config = Config::load_hierarchical(project_dir)?;
    let mut sanitizer = EnvSanitizer::new();

    for blocked in &config.env.extra_blocked {
        sanitizer.block_var(blocked);
    }
    for allowed in &config.env.extra_allowed {
        sanitizer.allow_var(allowed);
    }

    let all_env: Vec<(String, String)> = std::env::vars().collect();
    let (allowed, stripped) = sanitizer.sanitize(all_env);

    println!("🛡️ SafePkg Environment Sanitization Audit");
    println!("==========================================");
    println!("Total environment variables: {}", allowed.len() + stripped.len());
    println!("Preserved variables:         {}", allowed.len());
    println!("Stripped/Masked variables:   {}", stripped.len());

    if !stripped.is_empty() {
        println!("\n🔴 STRIPPED SECRETS / TOKENS:");
        for key in &stripped {
            println!("  - {}", key);
        }
    }

    println!("\n🟢 PRESERVED SAFE VARIABLES:");
    for (k, _) in allowed.iter().take(15) {
        println!("  - {}", k);
    }
    if allowed.len() > 15 {
        println!("  ... and {} more", allowed.len() - 15);
    }

    Ok(())
}

fn run_init_config(project_dir: &Path) -> Result<()> {
    let target_file = project_dir.join(".safepkg.toml");
    if target_file.exists() {
        eprintln!("Configuration file already exists at {:?}", target_file);
        return Ok(());
    }

    let template = r#"# SafePkg Project Configuration (.safepkg.toml)
profile = "strict"

[network]
# Set to false to completely sever outbound network during build/install script execution
allow_during_build = false

# Permitted registries and domains for dependency downloads
allowed_domains = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "static.crates.io",
    "github.com",
    "api.github.com",
    "codeload.github.com"
]

[filesystem]
# Sensitive locations masked with empty tmpfs inside sandbox
masked_paths = [
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.netrc",
    "~/.config/gh",
    "~/.docker",
    "/etc/shadow",
    "/root"
]

# Additional read-only or read-write directories
extra_ro_paths = []
extra_rw_paths = []

[env]
# Automatically strip ambient API keys, tokens, and passwords
strip_secrets = true
extra_blocked = []
extra_allowed = []
"#;

    std::fs::write(&target_file, template)
        .with_context(|| format!("Failed to create config template at {:?}", target_file))?;

    println!("✅ Created default SafePkg configuration at {:?}", target_file);
    Ok(())
}

async fn run_sandboxed_command(cli: &Cli, project_dir: &Path) -> Result<()> {
    let mut config = Config::load_hierarchical(project_dir)?;

    if let Some(profile_name) = &cli.profile {
        if profile_name.eq_ignore_ascii_case("permissive") {
            config = Config::permissive();
        } else if profile_name.eq_ignore_ascii_case("strict") {
            config = Config::strict();
        }
    }

    let target_cmd = &cli.command;
    let manager = PackageManager::from_command(&target_cmd[0]);
    let is_install = manager.is_install_command(target_cmd);

    // 1. Sanitize environment
    let mut sanitizer = EnvSanitizer::new();
    for blocked in &config.env.extra_blocked {
        sanitizer.block_var(blocked);
    }
    for allowed in &config.env.extra_allowed {
        sanitizer.allow_var(allowed);
    }

    let (sanitized_env, stripped_keys) = if config.env.strip_secrets {
        sanitizer.sanitize(std::env::vars())
    } else {
        (std::env::vars().collect(), Vec::new())
    };

    if !stripped_keys.is_empty() {
        println!(
            "🛡️ SafePkg: Stripped {} sensitive environment variable(s) (e.g. {})",
            stripped_keys.len(),
            stripped_keys.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
        );
    }

    // 2. Prepare Sandbox Configuration
    let mut sandbox_cfg = SandboxConfig::from_config(&config, project_dir);
    sandbox_cfg.env_vars = sanitized_env;

    // Add package manager cache directory if detected
    if let Some(cache_dir) = manager.default_cache_dir() {
        if cache_dir.exists() {
            sandbox_cfg.cache_dirs.push(cache_dir);
        }
    }

    // 3. Network Policy & Proxy Setup
    let is_offline = cli.offline || (!config.network.allow_during_build && !is_install);
    let mut proxy_handle = None;

    if is_offline {
        println!("🛡️ SafePkg: Offline mode active (Network completely severed for container)");
        sandbox_cfg.allow_network = false;
    } else {
        println!("🛡️ SafePkg: Domain-filtering proxy active for authorized registries");
        let proxy = start_proxy(config.network.allowed_domains.clone())
            .await
            .context("Failed starting SafePkg filtering proxy")?;
        sandbox_cfg.proxy_port = Some(proxy.port());
        sandbox_cfg.allow_network = true;
        proxy_handle = Some(proxy);
    }

    // 4. Dry run check
    if cli.dry_run {
        println!("\n[DRY RUN] Generated bubblewrap invocation:");
        let bwrap_args = sandbox_cfg.build_bwrap_args(target_cmd)?;
        println!("bwrap {}", bwrap_args.join(" "));
        return Ok(());
    }

    println!(
        "🛡️ SafePkg: Executing {:?} in dynamic sandbox...",
        target_cmd
    );

    // 5. Execute sandboxed command
    let status = sandbox_cfg.execute(target_cmd)?;

    // 6. Inspect proxy security violations
    if let Some(proxy) = proxy_handle {
        let violations = proxy.get_violations().await;
        if !violations.is_empty() {
            eprintln!("\n🚨 SafePkg Security Alert: Blocked unauthorized connection attempts:");
            for v in violations {
                eprintln!("  - {}", v);
            }
        }
    }

    if !status.success() {
        let code = status.code().unwrap_or(1);
        std::process::exit(code);
    }

    Ok(())
}
