use crate::config::EnvConfig;
use std::collections::HashSet;

/// Sanitizes environment variables to prevent secret leakage into sandboxed child processes.
///
/// Operates in allowlist-first mode by default (`strict` profile): only known-safe runtime
/// variables and explicit exemptions are forwarded, and secret-matching keys are always stripped
/// unless explicitly exempted via `allow_var`.
#[derive(Debug, Clone)]
pub struct EnvSanitizer {
    allowlist_mode: bool,
    blocked_keywords: Vec<&'static str>,
    explicit_blocked: HashSet<String>,
    safe_allowlist: HashSet<String>,
    safe_prefixes: Vec<&'static str>,
    user_exempted: HashSet<String>,
}

impl Default for EnvSanitizer {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvSanitizer {
    pub fn new() -> Self {
        let mut explicit_blocked = HashSet::new();
        for key in &[
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_ACCESS_KEY_ID",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "NPM_TOKEN",
            "NPM_AUTH_TOKEN",
            "SSH_AUTH_SOCK",
            "DOCKER_AUTH_CONFIG",
            "GIT_CREDENTIALS",
            "VAULT_TOKEN",
            "ID_RSA",
            "PRIVATE_KEY",
            "KUBECONFIG",
            "DATABASE_URL",
            "REDIS_URL",
            "MONGO_URI",
            "MONGODB_URI",
            "POSTGRES_URL",
            "SENTRY_DSN",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ] {
            explicit_blocked.insert((*key).to_string());
        }

        let mut safe_allowlist = HashSet::new();
        for key in &[
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "TERM",
            "COLORTERM",
            "LANG",
            "LANGUAGE",
            "TZ",
            "TMPDIR",
            "TEMP",
            "TMP",
            "PWD",
            "SHLVL",
            "NODE_ENV",
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "DEBIAN_FRONTEND",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
            "NVM_DIR",
            "NVM_BIN",
            "FNM_DIR",
            "VOLTA_HOME",
            "PYENV_ROOT",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "CARGO_TERM_COLOR",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "CC",
            "CXX",
            "AR",
            "MAKE",
            "PKG_CONFIG_PATH",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "ALL_PROXY",
        ] {
            safe_allowlist.insert((*key).to_string());
        }

        let safe_prefixes = vec![
            "LC_",
            "NPM_CONFIG_",
            "YARN_",
            "PNPM_",
            "PIP_",
            "UV_",
            "CARGO_",
            "RUST_",
        ];

        let blocked_keywords = vec![
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PASSWD",
            "PRIVATE",
            "APIKEY",
            "API_KEY",
            "KEY",
            "CREDENTIAL",
            "AUTH",
            "DSN",
            "WEBHOOK",
            "BEARER",
            "COOKIE",
            "SESSION",
            "CONN_STR",
            "CONNECTION_STRING",
        ];

        Self {
            allowlist_mode: true,
            blocked_keywords,
            explicit_blocked,
            safe_allowlist,
            safe_prefixes,
            user_exempted: HashSet::new(),
        }
    }

    pub fn from_config(cfg: &EnvConfig) -> Self {
        let mut sanitizer = Self::new();
        sanitizer.set_allowlist_mode(cfg.allowlist_mode);
        for blocked in &cfg.extra_blocked {
            sanitizer.block_var(blocked);
        }
        for allowed in &cfg.extra_allowed {
            sanitizer.allow_var(allowed);
        }
        sanitizer
    }

    pub fn set_allowlist_mode(&mut self, enabled: bool) {
        self.allowlist_mode = enabled;
    }

    /// Add custom explicit blocked environment variables.
    pub fn block_var(&mut self, name: &str) {
        let upper = name.to_ascii_uppercase();
        self.user_exempted.remove(&upper);
        self.explicit_blocked.insert(upper);
    }

    /// Add an explicit user exemption for a specific variable name.
    pub fn allow_var(&mut self, name: &str) {
        let upper = name.to_ascii_uppercase();
        self.explicit_blocked.remove(&upper);
        self.user_exempted.insert(upper.clone());
        self.safe_allowlist.insert(upper);
    }

    fn matches_secret_keyword(&self, upper: &str) -> bool {
        if self.explicit_blocked.contains(upper) {
            return true;
        }
        for keyword in &self.blocked_keywords {
            if upper.contains(keyword) {
                return true;
            }
        }
        false
    }

    /// Evaluates if an environment variable key is safe to forward.
    pub fn is_allowed(&self, key: &str) -> bool {
        let upper = key.to_ascii_uppercase();

        if self.explicit_blocked.contains(&upper) {
            return false;
        }

        if self.user_exempted.contains(&upper) {
            return true;
        }

        if self.matches_secret_keyword(&upper) {
            return false;
        }

        if !self.allowlist_mode {
            return true;
        }

        if self.safe_allowlist.contains(&upper) {
            return true;
        }

        self.safe_prefixes
            .iter()
            .any(|prefix| upper.starts_with(prefix))
    }

    /// Filters key-value environment pairs, returning only allowed variables and stripped keys.
    pub fn sanitize<I, K, V>(&self, env_vars: I) -> (Vec<(String, String)>, Vec<String>)
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut allowed = Vec::new();
        let mut stripped = Vec::new();

        for (k, v) in env_vars {
            let key_str = k.into();
            let val_str = v.into();

            if self.is_allowed(&key_str) {
                allowed.push((key_str, val_str));
            } else {
                stripped.push(key_str);
            }
        }

        (allowed, stripped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitizer_preserves_standard_env() {
        let sanitizer = EnvSanitizer::new();
        assert!(sanitizer.is_allowed("PATH"));
        assert!(sanitizer.is_allowed("HOME"));
        assert!(sanitizer.is_allowed("USER"));
        assert!(sanitizer.is_allowed("NODE_ENV"));
        assert!(sanitizer.is_allowed("http_proxy"));
        assert!(sanitizer.is_allowed("LC_ALL"));
    }

    #[test]
    fn test_sanitizer_blocks_known_and_key_tokens() {
        let sanitizer = EnvSanitizer::new();
        assert!(!sanitizer.is_allowed("AWS_SECRET_ACCESS_KEY"));
        assert!(!sanitizer.is_allowed("NPM_TOKEN"));
        assert!(!sanitizer.is_allowed("GITHUB_TOKEN"));
        assert!(!sanitizer.is_allowed("SSH_AUTH_SOCK"));
        assert!(!sanitizer.is_allowed("ENCRYPTION_KEY"));
        assert!(!sanitizer.is_allowed("DATABASE_URL"));
        assert!(!sanitizer.is_allowed("SENTRY_DSN"));
        assert!(!sanitizer.is_allowed("SLACK_WEBHOOK"));
        assert!(!sanitizer.is_allowed("NPM_CONFIG_TOKEN"));
    }

    #[test]
    fn test_sanitizer_allowlist_strips_arbitrary_unknown_vars() {
        let mut sanitizer = EnvSanitizer::new();
        assert!(!sanitizer.is_allowed("RANDOM_SENSITIVE_VAR"));
        sanitizer.allow_var("CUSTOM_BUILD_FLAG");
        assert!(sanitizer.is_allowed("CUSTOM_BUILD_FLAG"));

        // Permissive blocklist mode still blocks secret keywords
        sanitizer.set_allowlist_mode(false);
        assert!(sanitizer.is_allowed("APP_PORT"));
        assert!(!sanitizer.is_allowed("STRIPE_SECRET_KEY"));
    }

    #[test]
    fn test_sanitizer_filtering() {
        let sanitizer = EnvSanitizer::new();
        let sample = vec![
            ("PATH", "/usr/bin"),
            ("HOME", "/home/test"),
            ("NPM_TOKEN", "secret123"),
            ("AWS_SECRET_ACCESS_KEY", "xyz"),
            ("ENCRYPTION_KEY", "k123"),
            ("APP_PORT", "8080"),
        ];

        let (allowed, stripped) = sanitizer.sanitize(sample);
        assert_eq!(allowed.len(), 2);
        assert_eq!(stripped.len(), 4);
        assert!(stripped.contains(&"NPM_TOKEN".to_string()));
        assert!(stripped.contains(&"ENCRYPTION_KEY".to_string()));
        assert!(stripped.contains(&"APP_PORT".to_string()));
    }
}
