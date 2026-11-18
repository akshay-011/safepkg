use std::collections::HashSet;

/// Sanitizes environment variables to prevent secret leakage in child processes.
#[derive(Debug, Clone)]
pub struct EnvSanitizer {
    blocked_keywords: Vec<&'static str>,
    explicit_blocked: HashSet<String>,
    preserve_allowlist: HashSet<String>,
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
        ] {
            explicit_blocked.insert(key.to_string());
        }

        let mut preserve_allowlist = HashSet::new();
        for key in &[
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "TERM",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TMPDIR",
            "TEMP",
            "TMP",
            "NODE_ENV",
            "PWD",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "NO_PROXY",
            "no_proxy",
            "ALL_PROXY",
        ] {
            preserve_allowlist.insert(key.to_string());
        }

        let blocked_keywords = vec![
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PASSWD",
            "PRIVATE",
            "APIKEY",
            "API_KEY",
            "CREDENTIAL",
            "AUTH",
        ];

        Self {
            blocked_keywords,
            explicit_blocked,
            preserve_allowlist,
        }
    }

    /// Add custom explicit blocked environment variables.
    pub fn block_var(&mut self, name: &str) {
        self.explicit_blocked.insert(name.to_ascii_uppercase());
    }

    /// Add an exemption for a specific variable name.
    pub fn allow_var(&mut self, name: &str) {
        self.preserve_allowlist.insert(name.to_ascii_uppercase());
    }

    /// Evaluates if an environment variable key is safe to forward.
    pub fn is_allowed(&self, key: &str) -> bool {
        let upper = key.to_ascii_uppercase();

        if self.preserve_allowlist.contains(&upper) {
            return true;
        }

        if self.explicit_blocked.contains(&upper) {
            return false;
        }

        for keyword in &self.blocked_keywords {
            if upper.contains(keyword) {
                return false;
            }
        }

        true
    }

    /// Filters key-value environment pairs, returning only allowed variables and logging stripped keys.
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
    }

    #[test]
    fn test_sanitizer_blocks_known_tokens() {
        let sanitizer = EnvSanitizer::new();
        assert!(!sanitizer.is_allowed("AWS_SECRET_ACCESS_KEY"));
        assert!(!sanitizer.is_allowed("NPM_TOKEN"));
        assert!(!sanitizer.is_allowed("GITHUB_TOKEN"));
        assert!(!sanitizer.is_allowed("SSH_AUTH_SOCK"));
    }

    #[test]
    fn test_sanitizer_blocks_keywords() {
        let sanitizer = EnvSanitizer::new();
        assert!(!sanitizer.is_allowed("STRIPE_SECRET_KEY"));
        assert!(!sanitizer.is_allowed("DATABASE_PASSWORD"));
        assert!(!sanitizer.is_allowed("DEPLOY_AUTH_HEADER"));
        assert!(!sanitizer.is_allowed("MY_APIKEY"));
    }

    #[test]
    fn test_sanitizer_filtering() {
        let sanitizer = EnvSanitizer::new();
        let sample = vec![
            ("PATH", "/usr/bin"),
            ("HOME", "/home/test"),
            ("NPM_TOKEN", "secret123"),
            ("AWS_SECRET_ACCESS_KEY", "xyz"),
            ("APP_PORT", "8080"),
        ];

        let (allowed, stripped) = sanitizer.sanitize(sample);
        assert_eq!(allowed.len(), 3);
        assert_eq!(stripped.len(), 2);
        assert!(stripped.contains(&"NPM_TOKEN".to_string()));
        assert!(stripped.contains(&"AWS_SECRET_ACCESS_KEY".to_string()));
    }
}
