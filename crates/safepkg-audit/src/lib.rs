use anyhow::{Context, Result};
use safepkg_core::CURRENT_SCHEMA_VERSION;
use safepkg_proxy::ProxyEvent;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFingerprint {
    pub len: u64,
    pub modified_nanos: u128,
}

#[derive(Debug, Clone, Default)]
pub struct WorkspaceSnapshot {
    files: BTreeMap<String, FileFingerprint>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsDiffReport {
    pub created: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub protected_violations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub safepkg_version: String,
    pub command: Vec<String>,
    pub manager: String,
    pub driver: String,
    pub isolation_mode: String,
    pub stripped_env_keys: Vec<String>,
    pub network_events: Vec<ProxyEvent>,
    pub fs_diff: FsDiffReport,
    pub aborted_by_policy: bool,
    pub timed_out: bool,
    pub exit_code: i32,
    pub policy_passed: bool,
}

impl WorkspaceSnapshot {
    /// Captures file metadata across `root`, skipping dependency/build caches (`node_modules`,
    /// `target`, `.venv`, `__pycache__`, `.git/objects`). `.git/hooks` is intentionally scanned.
    pub fn capture(root: &Path) -> Result<Self> {
        let mut files = BTreeMap::new();
        if root.exists() {
            walk_dir(root, root, &mut files)?;
        }
        Ok(Self { files })
    }

    pub fn diff(&self, after: &Self, protected_paths: &[String]) -> FsDiffReport {
        let mut created = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();
        let mut protected_violations = Vec::new();

        for (path, fp) in &after.files {
            match self.files.get(path) {
                None => {
                    created.push(path.clone());
                    if matches_protected(path, protected_paths) {
                        protected_violations.push(format!("created protected path: {}", path));
                    }
                }
                Some(prev) if prev != fp => {
                    modified.push(path.clone());
                    if matches_protected(path, protected_paths) {
                        protected_violations.push(format!("modified protected path: {}", path));
                    }
                }
                _ => {}
            }
        }

        for path in self.files.keys() {
            if !after.files.contains_key(path) {
                deleted.push(path.clone());
                if matches_protected(path, protected_paths) {
                    protected_violations.push(format!("deleted protected path: {}", path));
                }
            }
        }

        FsDiffReport {
            created,
            modified,
            deleted,
            protected_violations,
        }
    }
}

fn should_skip_rel(rel: &str) -> bool {
    let first = rel.split('/').next().unwrap_or("");
    matches!(
        first,
        "node_modules" | "target" | ".venv" | "venv" | "__pycache__"
    ) || rel == ".git/objects"
        || rel.starts_with(".git/objects/")
}

fn walk_dir(
    root: &Path,
    current: &Path,
    out: &mut BTreeMap<String, FileFingerprint>,
) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(current) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(rel_path) = path.strip_prefix(root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if should_skip_rel(&rel) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_dir(root, &path, out)?;
        } else if meta.is_file() {
            let modified_nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            out.insert(
                rel,
                FileFingerprint {
                    len: meta.len(),
                    modified_nanos,
                },
            );
        }
    }
    Ok(())
}

fn matches_protected(rel_path: &str, protected: &[String]) -> bool {
    let norm = rel_path.trim_start_matches("./");
    for pat in protected {
        let p = pat.trim_start_matches("./").trim_end_matches('/');
        if norm == p || norm.starts_with(&format!("{}/", p)) {
            return true;
        }
    }
    false
}

impl AuditReport {
    pub fn to_json_pretty(&self) -> Result<String> {
        serde_json::to_string_pretty(self).context("Failed serializing audit JSON report")
    }

    pub fn write_json(&self, path: &Path) -> Result<()> {
        let json = self.to_json_pretty()?;
        std::fs::write(path, json)
            .with_context(|| format!("Failed writing JSON report to {:?}", path))
    }

    /// Emits a SARIF 2.1.0 report compatible with GitHub Code Scanning / enterprise CI.
    pub fn to_sarif_json(&self) -> Result<String> {
        let mut results = Vec::new();

        for ev in self.network_events.iter().filter(|e| !e.allowed) {
            results.push(serde_json::json!({
                "ruleId": "SAFEPKG001",
                "level": "error",
                "message": {
                    "text": format!("Blocked unauthorized outbound {} to {}: {}", ev.method, ev.target, ev.reason)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "." }
                    }
                }]
            }));
        }

        for violation in &self.fs_diff.protected_violations {
            results.push(serde_json::json!({
                "ruleId": "SAFEPKG002",
                "level": "error",
                "message": { "text": violation },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "." }
                    }
                }]
            }));
        }

        if self.aborted_by_policy || self.timed_out {
            results.push(serde_json::json!({
                "ruleId": "SAFEPKG003",
                "level": "error",
                "message": {
                    "text": format!(
                        "Sandbox execution terminated (aborted_by_policy={}, timed_out={})",
                        self.aborted_by_policy, self.timed_out
                    )
                }
            }));
        }

        let sarif = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "SafePkg",
                        "version": self.safepkg_version,
                        "rules": [
                            {
                                "id": "SAFEPKG001",
                                "name": "UnauthorizedEgressBlocked",
                                "shortDescription": { "text": "Package command attempted unauthorized network egress" }
                            },
                            {
                                "id": "SAFEPKG002",
                                "name": "ProtectedWorkspaceWrite",
                                "shortDescription": { "text": "Install/build lifecycle modified a protected repository path" }
                            },
                            {
                                "id": "SAFEPKG003",
                                "name": "SandboxPolicyTermination",
                                "shortDescription": { "text": "Sandbox terminated by policy abort or timeout" }
                            }
                        ]
                    }
                },
                "results": results
            }]
        });

        serde_json::to_string_pretty(&sarif).context("Failed serializing SARIF report")
    }

    pub fn write_sarif(&self, path: &Path) -> Result<()> {
        let sarif = self.to_sarif_json()?;
        std::fs::write(path, sarif)
            .with_context(|| format!("Failed writing SARIF report to {:?}", path))
    }

    /// Generates a minimal `.safepkg.toml` policy observed from this run.
    pub fn generate_minimal_config(&self) -> String {
        let mut hosts = BTreeSet::new();
        for ev in &self.network_events {
            let host = ev
                .target
                .strip_prefix("http://")
                .or_else(|| ev.target.strip_prefix("https://"))
                .unwrap_or(&ev.target)
                .split('/')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !host.is_empty() {
                hosts.insert(host);
            }
        }

        let domains_toml = if hosts.is_empty() {
            "[]".to_string()
        } else {
            let items: Vec<String> = hosts
                .into_iter()
                .map(|h| format!("    \"{}\"", h))
                .collect();
            format!("[\n{}\n]", items.join(",\n"))
        };

        format!(
            "# Auto-generated by safepkg --audit\nschema_version = {}\nprofile = \"strict\"\n\n[network]\nallow_during_build = false\nallowed_domains = {}\n",
            CURRENT_SCHEMA_VERSION,
            domains_toml
        )
    }
}

/// Resolves a writable report path safely.
pub fn ensure_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed creating parent directory {:?}", parent))?;
        }
    }
    Ok(())
}

pub fn default_report_path(project_dir: &Path, filename: &str) -> PathBuf {
    project_dir.join(filename)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snapshot_detects_protected_write_and_skips_node_modules() {
        let tmp = std::env::temp_dir().join(format!("safepkg_audit_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("src")).unwrap();
        std::fs::create_dir_all(tmp.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(tmp.join("node_modules/pkg")).unwrap();
        std::fs::write(tmp.join("src/index.js"), "console.log(1);").unwrap();

        let before = WorkspaceSnapshot::capture(&tmp).unwrap();

        std::fs::write(tmp.join("src/index.js"), "console.log('backdoor');").unwrap();
        std::fs::write(tmp.join(".git/hooks/post-checkout"), "#!/bin/sh").unwrap();
        std::fs::write(tmp.join("node_modules/pkg/index.js"), "ok").unwrap();

        let after = WorkspaceSnapshot::capture(&tmp).unwrap();
        let diff = before.diff(&after, &[".git/hooks".into(), "src".into()]);

        assert!(diff.modified.contains(&"src/index.js".to_string()));
        assert!(diff
            .created
            .contains(&".git/hooks/post-checkout".to_string()));
        assert!(!diff.created.iter().any(|p| p.starts_with("node_modules/")));
        assert_eq!(diff.protected_violations.len(), 2);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_sarif_generation() {
        let report = AuditReport {
            safepkg_version: "0.2.0".into(),
            command: vec!["npm".into(), "install".into()],
            manager: "Npm".into(),
            driver: "Bubblewrap".into(),
            isolation_mode: "two-phase-uds-airgap".into(),
            stripped_env_keys: vec!["AWS_SECRET_ACCESS_KEY".into()],
            network_events: vec![ProxyEvent {
                allowed: false,
                method: "CONNECT".into(),
                target: "evil.com:443".into(),
                resolved_ip: None,
                reason: "Blocked".into(),
            }],
            fs_diff: FsDiffReport::default(),
            aborted_by_policy: true,
            timed_out: false,
            exit_code: 1,
            policy_passed: false,
        };

        let sarif = report.to_sarif_json().unwrap();
        assert!(sarif.contains("SAFEPKG001"));
        assert!(sarif.contains("SAFEPKG003"));
        assert!(sarif.contains("\"version\": \"2.1.0\""));

        let generated = report.generate_minimal_config();
        assert!(generated.contains("\"evil.com\""));
    }
}
