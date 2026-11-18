use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub filesystem: FilesystemConfig,
    #[serde(default)]
    pub env: EnvConfig,
}

fn default_profile() -> String {
    "strict".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub allow_during_build: bool,
    #[serde(default = "default_allowed_domains")]
    pub allowed_domains: Vec<String>,
}

fn default_allowed_domains() -> Vec<String> {
    vec![
        "registry.npmjs.org".to_string(),
        "registry.yarnpkg.com".to_string(),
        "pypi.org".to_string(),
        "files.pythonhosted.org".to_string(),
        "crates.io".to_string(),
        "static.crates.io".to_string(),
        "github.com".to_string(),
        "api.github.com".to_string(),
        "codeload.github.com".to_string(),
    ]
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            allow_during_build: false,
            allowed_domains: default_allowed_domains(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesystemConfig {
    #[serde(default = "default_masked_paths")]
    pub masked_paths: Vec<String>,
    #[serde(default)]
    pub extra_ro_paths: Vec<String>,
    #[serde(default)]
    pub extra_rw_paths: Vec<String>,
}

fn default_masked_paths() -> Vec<String> {
    vec![
        "~/.ssh".to_string(),
        "~/.aws".to_string(),
        "~/.gnupg".to_string(),
        "~/.netrc".to_string(),
        "~/.config/gh".to_string(),
        "~/.docker".to_string(),
        "/etc/shadow".to_string(),
        "/root".to_string(),
    ]
}

impl Default for FilesystemConfig {
    fn default() -> Self {
        Self {
            masked_paths: default_masked_paths(),
            extra_ro_paths: Vec::new(),
            extra_rw_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvConfig {
    #[serde(default = "default_true")]
    pub strip_secrets: bool,
    #[serde(default)]
    pub extra_blocked: Vec<String>,
    #[serde(default)]
    pub extra_allowed: Vec<String>,
}

fn default_true() -> bool {
    true
}

impl Default for EnvConfig {
    fn default() -> Self {
        Self {
            strip_secrets: true,
            extra_blocked: Vec::new(),
            extra_allowed: Vec::new(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::strict()
    }
}

impl Config {
    pub fn strict() -> Self {
        Self {
            profile: "strict".to_string(),
            network: NetworkConfig {
                allow_during_build: false,
                allowed_domains: default_allowed_domains(),
            },
            filesystem: FilesystemConfig::default(),
            env: EnvConfig::default(),
        }
    }

    pub fn permissive() -> Self {
        Self {
            profile: "permissive".to_string(),
            network: NetworkConfig {
                allow_during_build: true,
                allowed_domains: default_allowed_domains(),
            },
            filesystem: FilesystemConfig {
                masked_paths: vec!["~/.ssh".to_string(), "~/.aws".to_string()],
                extra_ro_paths: Vec::new(),
                extra_rw_paths: Vec::new(),
            },
            env: EnvConfig {
                strip_secrets: false,
                extra_blocked: Vec::new(),
                extra_allowed: Vec::new(),
            },
        }
    }

    /// Loads configuration hierarchically:
    /// 1. Project-level: `.safepkg.toml` or `safepkg.toml`
    /// 2. User-level: `~/.config/safepkg/config.toml`
    /// 3. Default fallback (Strict profile)
    pub fn load_hierarchical<P: AsRef<Path>>(project_root: P) -> Result<Self> {
        let root = project_root.as_ref();
        let project_candidates = [root.join(".safepkg.toml"), root.join("safepkg.toml")];

        for path in &project_candidates {
            if path.exists() {
                let content = std::fs::read_to_string(path)
                    .with_context(|| format!("Failed to read project config at {:?}", path))?;
                let config: Config = toml::from_str(&content)
                    .with_context(|| format!("Failed to parse TOML in {:?}", path))?;
                return Ok(config);
            }
        }

        if let Ok(home) = std::env::var("HOME") {
            let user_config = PathBuf::from(home)
                .join(".config")
                .join("safepkg")
                .join("config.toml");
            if user_config.exists() {
                let content = std::fs::read_to_string(&user_config).with_context(|| {
                    format!("Failed to read user config at {:?}", user_config)
                })?;
                let config: Config = toml::from_str(&content)
                    .with_context(|| format!("Failed to parse TOML in {:?}", user_config))?;
                return Ok(config);
            }
        }

        Ok(Config::strict())
    }

    /// Resolves path strings, replacing leading `~` with the current user's home directory.
    pub fn resolve_path(raw: &str) -> PathBuf {
        if raw.starts_with("~/") || raw == "~" {
            if let Ok(home) = std::env::var("HOME") {
                let sub = if raw == "~" { "" } else { &raw[2..] };
                return PathBuf::from(home).join(sub);
            }
        }
        PathBuf::from(raw)
    }

    /// Returns resolved masked paths that exist on the host.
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
        assert_eq!(cfg.profile, "strict");
        assert!(!cfg.network.allow_during_build);
        assert!(cfg.network.allowed_domains.contains(&"registry.npmjs.org".to_string()));
        assert!(cfg.env.strip_secrets);
    }

    #[test]
    fn test_parse_custom_toml() {
        let toml_str = r#"
            profile = "custom"

            [network]
            allow_during_build = true
            allowed_domains = ["example.com", "npm.company.internal"]

            [filesystem]
            masked_paths = ["~/.custom_secret"]
        "#;

        let cfg: Config = toml::from_str(toml_str).expect("Valid TOML");
        assert_eq!(cfg.profile, "custom");
        assert!(cfg.network.allow_during_build);
        assert_eq!(cfg.network.allowed_domains, vec!["example.com", "npm.company.internal"]);
        assert_eq!(cfg.filesystem.masked_paths, vec!["~/.custom_secret"]);
    }

    #[test]
    fn test_resolve_path_home() {
        let resolved = Config::resolve_path("~/.ssh");
        if let Ok(home) = std::env::var("HOME") {
            assert_eq!(resolved, PathBuf::from(home).join(".ssh"));
        }
    }
}
