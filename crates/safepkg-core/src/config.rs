use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const CURRENT_SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub env: EnvConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub audit: AuditConfig,
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

fn default_profile() -> String {
    "strict".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub allow_during_build: bool,
    #[serde(default)]
    pub allow_git_deps: bool,
    #[serde(default)]
    pub allow_subdomains: bool,
    #[serde(default = "default_allowed_domains")]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub extra_allowed_domains: Vec<String>,
    #[serde(default = "default_allowed_ports")]
    pub allowed_ports: Vec<u16>,
    #[serde(default = "default_true")]
    pub fail_fast_on_violation: bool,
}

pub fn default_allowed_domains() -> Vec<String> {
    vec![
        "registry.npmjs.org".to_string(),
        "registry.yarnpkg.com".to_string(),
        "pypi.org".to_string(),
        "files.pythonhosted.org".to_string(),
        "crates.io".to_string(),
        "static.crates.io".to_string(),
        "index.crates.io".to_string(),
        "codeload.github.com".to_string(),
        "objects.githubusercontent.com".to_string(),
    ]
}

fn default_allowed_ports() -> Vec<u16> {
    vec![443]
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            allow_during_build: false,
            allow_git_deps: false,
            allow_subdomains: false,
            allowed_domains: default_allowed_domains(),
            extra_allowed_domains: Vec::new(),
            allowed_ports: default_allowed_ports(),
            fail_fast_on_violation: true,
        }
    }
}

impl NetworkConfig {
    /// Returns the effective domain allowlist including `extra_allowed_domains` and optional git deps.
    pub fn effective_allowed_domains(&self) -> Vec<String> {
        let mut out = self.allowed_domains.clone();
        for d in &self.extra_allowed_domains {
            if !out.contains(d) {
                out.push(d.clone());
            }
        }
        if self.allow_git_deps {
            for git_host in &["github.com", "api.github.com"] {
                if !out.iter().any(|d| d == git_host) {
                    out.push((*git_host).to_string());
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemConfig {
    #[serde(default = "default_masked_paths")]
    pub masked_paths: Vec<String>,
    #[serde(default)]
    pub extra_ro_paths: Vec<String>,
    #[serde(default)]
    pub extra_rw_paths: Vec<String>,
    #[serde(default)]
    pub isolated_cache: bool,
}

pub fn default_masked_paths() -> Vec<String> {
    vec![
        "~/.ssh".to_string(),
        "~/.aws".to_string(),
        "~/.gnupg".to_string(),
        "~/.netrc".to_string(),
        "~/.config/gh".to_string(),
        "~/.docker".to_string(),
        "~/.kube".to_string(),
        "~/.npmrc".to_string(),
        "~/.pypirc".to_string(),
        "~/.cargo/credentials.toml".to_string(),
        "~/.cargo/credentials".to_string(),
        "/etc/shadow".to_string(),
        "/root".to_string(),
        ".env".to_string(),
        ".env.*".to_string(),
        ".git/hooks".to_string(),
        ".npmrc".to_string(),
        ".pypirc".to_string(),
    ]
}

impl Default for FilesystemConfig {
    fn default() -> Self {
        Self {
            masked_paths: default_masked_paths(),
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
            isolated_cache: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvConfig {
    #[serde(default = "default_true")]
    pub strip_secrets: bool,
    #[serde(default = "default_true")]
    pub allowlist_mode: bool,
    #[serde(default)]
    pub extra_blocked: Vec<String>,
    #[serde(default)]
    pub extra_allowed: Vec<String>,
}

impl Default for EnvConfig {
    fn default() -> Self {
        Self {
            strip_secrets: true,
            allowlist_mode: true,
            extra_blocked: Vec::new(),
            extra_allowed: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default = "default_max_memory_mb")]
    pub max_memory_mb: u64,
    #[serde(default = "default_max_pids")]
    pub max_pids: u64,
}

fn default_timeout_secs() -> u64 {
    600
}

fn default_max_memory_mb() -> u64 {
    0
}

fn default_max_pids() -> u64 {
    256
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            timeout_secs: default_timeout_secs(),
            max_memory_mb: default_max_memory_mb(),
            max_pids: default_max_pids(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    #[serde(default = "default_protected_paths")]
    pub protected_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub fail_on_protected_write: bool,
    #[serde(default)]
    pub fail_on_unexpected_write: bool,
}

fn default_protected_paths() -> Vec<String> {
    vec![
        ".git/hooks".to_string(),
        ".github/workflows".to_string(),
        "src".to_string(),
    ]
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            protected_paths: default_protected_paths(),
            fail_on_protected_write: true,
            fail_on_unexpected_write: false,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::strict()
    }
}

/// Partial overlay representation used for hierarchical layering.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialConfig {
    schema_version: Option<u32>,
    profile: Option<String>,
    network: Option<PartialNetworkConfig>,
    filesystem: Option<PartialFilesystemConfig>,
    env: Option<PartialEnvConfig>,
    limits: Option<PartialLimitsConfig>,
    audit: Option<PartialAuditConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialNetworkConfig {
    allow_during_build: Option<bool>,
    allow_git_deps: Option<bool>,
    allow_subdomains: Option<bool>,
    allowed_domains: Option<Vec<String>>,
    extra_allowed_domains: Option<Vec<String>>,
    allowed_ports: Option<Vec<u16>>,
    fail_fast_on_violation: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialFilesystemConfig {
    masked_paths: Option<Vec<String>>,
    extra_ro_paths: Option<Vec<String>>,
    extra_rw_paths: Option<Vec<String>>,
    isolated_cache: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialEnvConfig {
    strip_secrets: Option<bool>,
    allowlist_mode: Option<bool>,
    extra_blocked: Option<Vec<String>>,
    extra_allowed: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialLimitsConfig {
    timeout_secs: Option<u64>,
    max_memory_mb: Option<u64>,
    max_pids: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialAuditConfig {
    protected_paths: Option<Vec<String>>,
    fail_on_protected_write: Option<bool>,
    fail_on_unexpected_write: Option<bool>,
}

impl Config {
    pub fn strict() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            profile: "strict".to_string(),
            network: NetworkConfig::default(),
            filesystem: FilesystemConfig::default(),
            env: EnvConfig::default(),
            limits: LimitsConfig::default(),
            audit: AuditConfig::default(),
        }
    }

    pub fn permissive() -> Self {
        let mut domains = default_allowed_domains();
        domains.push("github.com".to_string());
        domains.push("api.github.com".to_string());

        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            profile: "permissive".to_string(),
            network: NetworkConfig {
                allow_during_build: true,
                allow_git_deps: true,
                allow_subdomains: true,
                allowed_domains: domains,
                extra_allowed_domains: Vec::new(),
                allowed_ports: vec![443, 80],
                fail_fast_on_violation: false,
            },
            filesystem: FilesystemConfig {
                masked_paths: vec![
                    "~/.ssh".to_string(),
                    "~/.aws".to_string(),
                    "~/.gnupg".to_string(),
                ],
                extra_ro_paths: Vec::new(),
                extra_rw_paths: Vec::new(),
                isolated_cache: false,
            },
            env: EnvConfig {
                strip_secrets: true,
                allowlist_mode: false,
                extra_blocked: Vec::new(),
                extra_allowed: Vec::new(),
            },
            limits: LimitsConfig {
                timeout_secs: 1200,
                max_memory_mb: 0,
                max_pids: 0,
            },
            audit: AuditConfig {
                protected_paths: default_protected_paths(),
                fail_on_protected_write: false,
                fail_on_unexpected_write: false,
            },
        }
    }

    pub fn from_profile_name(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "strict" => Ok(Self::strict()),
            "permissive" => Ok(Self::permissive()),
            other => bail!(
                "Unknown SafePkg profile '{}'. Supported profiles: strict, permissive",
                other
            ),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version == 0 || self.schema_version > CURRENT_SCHEMA_VERSION {
            bail!(
                "Unsupported SafePkg config schema_version {} (supported: 1..={})",
                self.schema_version,
                CURRENT_SCHEMA_VERSION
            );
        }
        if self.network.allowed_ports.is_empty() {
            bail!("network.allowed_ports cannot be empty");
        }
        Ok(())
    }

    fn apply_partial(&mut self, p: PartialConfig) -> Result<()> {
        if let Some(v) = p.schema_version {
            self.schema_version = v;
        }
        if let Some(prof) = p.profile {
            if prof.eq_ignore_ascii_case("permissive") {
                *self = Self::permissive();
            } else if prof.eq_ignore_ascii_case("strict") {
                *self = Self::strict();
            } else {
                self.profile = prof;
            }
        }
        if let Some(net) = p.network {
            if let Some(v) = net.allow_during_build {
                self.network.allow_during_build = v;
            }
            if let Some(v) = net.allow_git_deps {
                self.network.allow_git_deps = v;
            }
            if let Some(v) = net.allow_subdomains {
                self.network.allow_subdomains = v;
            }
            if let Some(v) = net.allowed_domains {
                self.network.allowed_domains = v;
            }
            if let Some(v) = net.extra_allowed_domains {
                for d in v {
                    if !self.network.extra_allowed_domains.contains(&d) {
                        self.network.extra_allowed_domains.push(d);
                    }
                }
            }
            if let Some(v) = net.allowed_ports {
                self.network.allowed_ports = v;
            }
            if let Some(v) = net.fail_fast_on_violation {
                self.network.fail_fast_on_violation = v;
            }
        }
        if let Some(fs) = p.filesystem {
            if let Some(v) = fs.masked_paths {
                self.filesystem.masked_paths = v;
            }
            if let Some(v) = fs.extra_ro_paths {
                self.filesystem.extra_ro_paths.extend(v);
            }
            if let Some(v) = fs.extra_rw_paths {
                self.filesystem.extra_rw_paths.extend(v);
            }
            if let Some(v) = fs.isolated_cache {
                self.filesystem.isolated_cache = v;
            }
        }
        if let Some(env) = p.env {
            if let Some(v) = env.strip_secrets {
                self.env.strip_secrets = v;
            }
            if let Some(v) = env.allowlist_mode {
                self.env.allowlist_mode = v;
            }
            if let Some(v) = env.extra_blocked {
                self.env.extra_blocked.extend(v);
            }
            if let Some(v) = env.extra_allowed {
                self.env.extra_allowed.extend(v);
            }
        }
        if let Some(lim) = p.limits {
            if let Some(v) = lim.timeout_secs {
                self.limits.timeout_secs = v;
            }
            if let Some(v) = lim.max_memory_mb {
                self.limits.max_memory_mb = v;
            }
            if let Some(v) = lim.max_pids {
                self.limits.max_pids = v;
            }
        }
        if let Some(aud) = p.audit {
            if let Some(v) = aud.protected_paths {
                self.audit.protected_paths = v;
            }
            if let Some(v) = aud.fail_on_protected_write {
                self.audit.fail_on_protected_write = v;
            }
            if let Some(v) = aud.fail_on_unexpected_write {
                self.audit.fail_on_unexpected_write = v;
            }
        }
        self.validate()
    }

    /// Loads and layers configuration hierarchically:
    /// 1. Base profile (`strict` by default, or `profile_override` if specified)
    /// 2. User-level: `~/.config/safepkg/config.toml`
    /// 3. Project-level: `.safepkg.toml` or `safepkg.toml`
    pub fn load_hierarchical<P: AsRef<Path>>(project_root: P) -> Result<Self> {
        Self::load_with_profile(project_root, None)
    }

    pub fn load_with_profile<P: AsRef<Path>>(
        project_root: P,
        profile_override: Option<&str>,
    ) -> Result<Self> {
        let mut cfg = match profile_override {
            Some(name) => Self::from_profile_name(name)?,
            None => Self::strict(),
        };

        if let Ok(home) = std::env::var("HOME") {
            let user_config = PathBuf::from(home)
                .join(".config")
                .join("safepkg")
                .join("config.toml");
            if user_config.exists() {
                let content = std::fs::read_to_string(&user_config)
                    .with_context(|| format!("Failed to read user config at {:?}", user_config))?;
                let partial: PartialConfig = toml::from_str(&content)
                    .with_context(|| format!("Failed to parse TOML in {:?}", user_config))?;
                cfg.apply_partial(partial)?;
            }
        }

        let root = project_root.as_ref();
        let project_candidates = [root.join(".safepkg.toml"), root.join("safepkg.toml")];
        for path in &project_candidates {
            if path.exists() {
                let content = std::fs::read_to_string(path)
                    .with_context(|| format!("Failed to read project config at {:?}", path))?;
                let partial: PartialConfig = toml::from_str(&content)
                    .with_context(|| format!("Failed to parse TOML in {:?}", path))?;
                cfg.apply_partial(partial)?;
                break;
            }
        }

        // Re-apply explicit CLI profile override if user explicitly passed --profile
        if let Some(name) = profile_override {
            let base = Self::from_profile_name(name)?;
            cfg.profile = base.profile;
            cfg.network.allow_during_build = base.network.allow_during_build;
            cfg.network.allow_subdomains = base.network.allow_subdomains;
            cfg.network.fail_fast_on_violation = base.network.fail_fast_on_violation;
            cfg.env.allowlist_mode = base.env.allowlist_mode;
            cfg.audit.fail_on_protected_write = base.audit.fail_on_protected_write;
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Resolves path strings:
    /// - Leading `~` expands against `$HOME`
    /// - Relative paths resolve against `project_root`
    pub fn resolve_path_in<P: AsRef<Path>>(raw: &str, project_root: P) -> PathBuf {
        if raw.starts_with("~/") || raw == "~" {
            if let Ok(home) = std::env::var("HOME") {
                let sub = if raw == "~" { "" } else { &raw[2..] };
                return PathBuf::from(home).join(sub);
            }
        }
        let p = PathBuf::from(raw);
        if p.is_relative() {
            project_root.as_ref().join(p)
        } else {
            p
        }
    }

    /// Backward-compatible path resolver for absolute/`~` paths.
    pub fn resolve_path(raw: &str) -> PathBuf {
        if raw.starts_with("~/") || raw == "~" {
            if let Ok(home) = std::env::var("HOME") {
                let sub = if raw == "~" { "" } else { &raw[2..] };
                return PathBuf::from(home).join(sub);
            }
        }
        PathBuf::from(raw)
    }

    /// Returns resolved masked paths that exist on the host, including `.env.*` globs in `project_root`.
    pub fn resolved_masked_paths_for<P: AsRef<Path>>(&self, project_root: P) -> Vec<PathBuf> {
        let root = project_root.as_ref();
        let mut out = Vec::new();

        for raw in &self.filesystem.masked_paths {
            if raw == ".env.*" {
                if let Ok(entries) = std::fs::read_dir(root) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let name_str = name.to_string_lossy();
                        if name_str.starts_with(".env.") && !out.contains(&entry.path()) {
                            out.push(entry.path());
                        }
                    }
                }
                continue;
            }
            let resolved = Self::resolve_path_in(raw, root);
            if resolved.exists() && !out.contains(&resolved) {
                out.push(resolved);
            }
        }

        out
    }

    pub fn resolved_masked_paths(&self) -> Vec<PathBuf> {
        self.filesystem
            .masked_paths
            .iter()
            .map(|p| Self::resolve_path(p))
            .filter(|p| p.exists())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config_strict() {
        let cfg = Config::strict();
        assert_eq!(cfg.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(cfg.profile, "strict");
        assert!(!cfg.network.allow_during_build);
        assert!(!cfg.network.allow_subdomains);
        assert!(cfg
            .network
            .allowed_domains
            .contains(&"registry.npmjs.org".to_string()));
        assert!(!cfg
            .network
            .allowed_domains
            .contains(&"github.com".to_string()));
        assert!(cfg.env.strip_secrets);
        assert!(cfg.env.allowlist_mode);
    }

    #[test]
    fn test_parse_custom_toml_and_reject_unknown_fields() {
        let toml_str = r#"
            profile = "custom"

            [network]
            allow_during_build = true
            allowed_domains = ["example.com", "npm.company.internal"]
            extra_allowed_domains = ["artifacts.company.internal"]

            [filesystem]
            masked_paths = ["~/.custom_secret"]
        "#;

        let mut cfg = Config::strict();
        let partial: PartialConfig = toml::from_str(toml_str).expect("Valid TOML");
        cfg.apply_partial(partial).expect("Apply partial");
        assert_eq!(cfg.profile, "custom");
        assert!(cfg.network.allow_during_build);
        assert!(cfg
            .network
            .effective_allowed_domains()
            .contains(&"artifacts.company.internal".to_string()));

        let bad_toml = r#"
            [network]
            typo_field = true
        "#;
        assert!(toml::from_str::<PartialConfig>(bad_toml).is_err());
    }

    #[test]
    fn test_unknown_profile_rejected() {
        assert!(Config::from_profile_name("nonexistent").is_err());
    }

    #[test]
    fn test_resolve_path_home_and_relative() {
        let resolved = Config::resolve_path("~/.ssh");
        if let Ok(home) = std::env::var("HOME") {
            assert_eq!(resolved, PathBuf::from(home).join(".ssh"));
        }
        let rel = Config::resolve_path_in(".env", "/tmp/myproj");
        assert_eq!(rel, PathBuf::from("/tmp/myproj/.env"));
    }

    #[test]
    fn test_layered_project_override_merges_with_defaults() {
        let tmp = std::env::temp_dir().join(format!("safepkg_cfg_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join(".safepkg.toml"),
            r#"
[network]
extra_allowed_domains = ["npm.corp.internal"]
[env]
extra_allowed = ["CORP_BUILD_FLAG"]
"#,
        )
        .unwrap();

        let cfg = Config::load_hierarchical(&tmp).unwrap();
        assert!(cfg
            .network
            .effective_allowed_domains()
            .contains(&"registry.npmjs.org".to_string()));
        assert!(cfg
            .network
            .effective_allowed_domains()
            .contains(&"npm.corp.internal".to_string()));
        assert!(cfg
            .env
            .extra_allowed
            .contains(&"CORP_BUILD_FLAG".to_string()));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
