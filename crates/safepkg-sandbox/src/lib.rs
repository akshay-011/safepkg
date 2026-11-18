use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    pub project_dir: PathBuf,
    pub cache_dirs: Vec<PathBuf>,
    pub masked_paths: Vec<PathBuf>,
    pub extra_ro_binds: Vec<(PathBuf, PathBuf)>,
    pub extra_rw_binds: Vec<(PathBuf, PathBuf)>,
    pub allow_network: bool,
    pub env_vars: Vec<(String, String)>,
    pub proxy_port: Option<u16>,
}

impl SandboxConfig {
    pub fn new<P: AsRef<Path>>(project_dir: P) -> Self {
        Self {
            project_dir: project_dir.as_ref().to_path_buf(),
            cache_dirs: Vec::new(),
            masked_paths: Vec::new(),
            extra_ro_binds: Vec::new(),
            extra_rw_binds: Vec::new(),
            allow_network: true,
            env_vars: Vec::new(),
            proxy_port: None,
        }
    }

    /// Initializes a sandbox configuration directly from a `safepkg_core::Config`.
    pub fn from_config<P: AsRef<Path>>(cfg: &safepkg_core::Config, project_dir: P) -> Self {
        let mut s = Self::new(project_dir);
        s.masked_paths = cfg.resolved_masked_paths();
        s.allow_network = cfg.network.allow_during_build;
        for ro in &cfg.filesystem.extra_ro_paths {
            let p = safepkg_core::Config::resolve_path(ro);
            s.extra_ro_binds.push((p.clone(), p));
        }
        for rw in &cfg.filesystem.extra_rw_paths {
            let p = safepkg_core::Config::resolve_path(rw);
            s.extra_rw_binds.push((p.clone(), p));
        }
        s
    }

    /// Builds command-line arguments for bubblewrap (`bwrap`).
    pub fn build_bwrap_args(&self, target_cmd: &[String]) -> Result<Vec<String>> {
        if target_cmd.is_empty() {
            bail!("Target command cannot be empty");
        }

        let mut args = vec![
            "--unshare-all".to_string(),
            "--die-with-parent".to_string(),
            "--new-session".to_string(),
            "--proc".to_string(),
            "/proc".to_string(),
            "--dev".to_string(),
            "/dev".to_string(),
            "--tmpfs".to_string(),
            "/tmp".to_string(),
        ];

        if self.allow_network {
            args.push("--share-net".to_string());
        }

        // Read-only system mounts with UsrMerge support (/usr, /bin, /lib, /lib64)
        if Path::new("/usr").exists() {
            args.push("--ro-bind".to_string());
            args.push("/usr".to_string());
            args.push("/usr".to_string());
        }

        for link in &["/bin", "/lib", "/lib64"] {
            let p = Path::new(link);
            if let Ok(target) = std::fs::read_link(p) {
                args.push("--symlink".to_string());
                args.push(target.to_string_lossy().to_string());
                args.push(link.to_string());
            } else if p.is_dir() {
                args.push("--ro-bind".to_string());
                args.push(link.to_string());
                args.push(link.to_string());
            }
        }

        let system_ro = [
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/pki",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
        ];

        for ro in &system_ro {
            let path = Path::new(ro);
            if path.exists() {
                args.push("--ro-bind".to_string());
                args.push(ro.to_string());
                args.push(ro.to_string());
            }
        }

        // Mask sensitive paths with empty tmpfs or /dev/null
        for masked in &self.masked_paths {
            if masked.exists() {
                let path_str = masked.to_string_lossy().to_string();
                if masked.is_dir() {
                    args.push("--tmpfs".to_string());
                    args.push(path_str);
                } else if masked.is_file() {
                    args.push("--ro-bind".to_string());
                    args.push("/dev/null".to_string());
                    args.push(path_str);
                }
            }
        }

        // Additional read-only mounts
        for (src, dest) in &self.extra_ro_binds {
            if src.exists() {
                args.push("--ro-bind".to_string());
                args.push(src.to_string_lossy().to_string());
                args.push(dest.to_string_lossy().to_string());
            }
        }

        // Additional read-write mounts
        for (src, dest) in &self.extra_rw_binds {
            if src.exists() {
                args.push("--bind".to_string());
                args.push(src.to_string_lossy().to_string());
                args.push(dest.to_string_lossy().to_string());
            }
        }

        // Cache directories (e.g. ~/.npm, ~/.cache)
        for cache in &self.cache_dirs {
            if cache.exists() {
                let cache_str = cache.to_string_lossy().to_string();
                args.push("--bind".to_string());
                args.push(cache_str.clone());
                args.push(cache_str);
            }
        }

        // Project directory (read-write)
        let proj_str = self.project_dir.to_string_lossy().to_string();
        args.push("--bind".to_string());
        args.push(proj_str.clone());
        args.push(proj_str.clone());

        args.push("--chdir".to_string());
        args.push(proj_str);

        // Sanitize environment variables inside container
        args.push("--clearenv".to_string());
        for (k, v) in &self.env_vars {
            args.push("--setenv".to_string());
            args.push(k.clone());
            args.push(v.clone());
        }

        // Inject proxy environment if configured
        if let Some(port) = self.proxy_port {
            let proxy_url = format!("http://127.0.0.1:{}", port);
            for var in &[
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "http_proxy",
                "https_proxy",
                "ALL_PROXY",
                "npm_config_proxy",
                "npm_config_https_proxy",
            ] {
                args.push("--setenv".to_string());
                args.push(var.to_string());
                args.push(proxy_url.clone());
            }
        }

        args.push("--".to_string());
        args.extend(target_cmd.iter().cloned());

        Ok(args)
    }

    /// Executes the sandboxed command synchronously.
    pub fn execute(&self, target_cmd: &[String]) -> Result<ExitStatus> {
        let bwrap_path = which_bwrap()?;
        let args = self.build_bwrap_args(target_cmd)?;

        let mut child = Command::new(&bwrap_path)
            .args(&args)
            .spawn()
            .with_context(|| format!("Failed to spawn bwrap at {:?}", bwrap_path))?;

        let status = child
            .wait()
            .context("Failed waiting for sandboxed process completion")?;

        Ok(status)
    }
}

fn which_bwrap() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("bwrap");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    let default = PathBuf::from("/usr/bin/bwrap");
    if default.is_file() {
        return Ok(default);
    }
    bail!("bubblewrap (`bwrap`) executable not found in PATH or /usr/bin/bwrap. Please install bubblewrap.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bwrap_args_structure() {
        let mut cfg = SandboxConfig::new("/tmp/test-project");
        cfg.allow_network = false;
        cfg.masked_paths.push(PathBuf::from("/tmp")); // exists
        cfg.env_vars.push(("PATH".into(), "/usr/bin".into()));
        cfg.proxy_port = Some(8080);

        let target = vec!["npm".to_string(), "install".to_string()];
        let args = cfg.build_bwrap_args(&target).expect("Build args");

        assert!(args.contains(&"--unshare-all".to_string()));
        assert!(!args.contains(&"--share-net".to_string()));
        assert!(args.contains(&"--clearenv".to_string()));
        assert!(args.contains(&"HTTP_PROXY".to_string()));
        assert!(args.contains(&"http://127.0.0.1:8080".to_string()));
        assert_eq!(args.last().unwrap(), "install");
    }

    #[test]
    fn test_bwrap_network_toggle() {
        let mut cfg = SandboxConfig::new("/tmp");
        cfg.allow_network = true;

        let target = vec!["npm".to_string()];
        let args = cfg.build_bwrap_args(&target).expect("Build args");
        assert!(args.contains(&"--share-net".to_string()));
    }
}
