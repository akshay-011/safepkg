pub mod landlock;
pub mod relay;
pub mod seccomp;

use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use tokio::sync::watch;
use tokio::time::Duration;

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
    pub uds_proxy_socket: Option<PathBuf>,
    pub timeout_secs: u64,
    pub max_memory_mb: u64,
    pub max_pids: u64,
    pub use_internal_init: bool,
    pub fallback_lsm: bool,
    pub toolchain_ro_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverKind {
    Bubblewrap,
    NativeLsmFallback,
}

#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub status: ExitStatus,
    pub aborted_by_policy: bool,
    pub timed_out: bool,
    pub driver: DriverKind,
}

impl SandboxConfig {
    pub fn new<P: AsRef<Path>>(project_dir: P) -> Self {
        Self {
            project_dir: project_dir.as_ref().to_path_buf(),
            cache_dirs: Vec::new(),
            masked_paths: Vec::new(),
            extra_ro_binds: Vec::new(),
            extra_rw_binds: Vec::new(),
            allow_network: false,
            env_vars: Vec::new(),
            proxy_port: None,
            uds_proxy_socket: None,
            timeout_secs: 600,
            max_memory_mb: 0,
            max_pids: 0,
            use_internal_init: true,
            fallback_lsm: false,
            toolchain_ro_paths: discover_toolchain_paths(),
        }
    }

    /// Initializes a sandbox configuration directly from `safepkg_core::Config`.
    pub fn from_config<P: AsRef<Path>>(cfg: &safepkg_core::Config, project_dir: P) -> Self {
        let proj = project_dir.as_ref();
        let mut s = Self::new(proj);
        s.masked_paths = cfg.resolved_masked_paths_for(proj);
        s.allow_network = cfg.network.allow_during_build;
        s.timeout_secs = cfg.limits.timeout_secs;
        s.max_memory_mb = cfg.limits.max_memory_mb;
        s.max_pids = cfg.limits.max_pids;

        for ro in &cfg.filesystem.extra_ro_paths {
            let p = safepkg_core::Config::resolve_path_in(ro, proj);
            s.extra_ro_binds.push((p.clone(), p));
        }
        for rw in &cfg.filesystem.extra_rw_paths {
            let p = safepkg_core::Config::resolve_path_in(rw, proj);
            s.extra_rw_binds.push((p.clone(), p));
        }
        s
    }

    fn system_ro_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for p in &[
            "/usr",
            "/bin",
            "/lib",
            "/lib64",
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/pki",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/alternatives",
            "/etc/localtime",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/passwd",
            "/etc/group",
            "/etc/gitconfig",
        ] {
            let path = PathBuf::from(p);
            if path.exists() {
                paths.push(path);
            }
        }
        paths
    }

    /// Builds command-line arguments for `bwrap` with strict mount precedence.
    ///
    /// Mount order is strictly least-specific -> most-specific:
    /// system -> toolchains -> extra binds -> cache dirs -> project dir -> masked_paths (LAST).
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
            "--tmpfs".to_string(),
            "/run".to_string(),
        ];

        // Only share host network if explicitly requested WITHOUT a UDS bridge.
        if self.allow_network && self.uds_proxy_socket.is_none() {
            args.push("--share-net".to_string());
        }

        // 1. System read-only mounts with UsrMerge symlink handling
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

        for ro in &[
            "/etc/ssl",
            "/etc/ca-certificates",
            "/etc/pki",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/alternatives",
            "/etc/localtime",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/passwd",
            "/etc/group",
            "/etc/gitconfig",
        ] {
            let path = Path::new(ro);
            if path.exists() {
                args.push("--ro-bind".to_string());
                args.push(ro.to_string());
                args.push(ro.to_string());
            }
        }

        // Resolve /etc/resolv.conf symlink target (e.g. systemd-resolved) so it never dangles
        let resolv = Path::new("/etc/resolv.conf");
        if resolv.exists() {
            let resolved_resolv = resolv
                .canonicalize()
                .unwrap_or_else(|_| resolv.to_path_buf());
            if resolved_resolv.exists() {
                args.push("--ro-bind".to_string());
                args.push(resolved_resolv.to_string_lossy().to_string());
                args.push("/etc/resolv.conf".to_string());
            }
        }

        // 2. Auto-discovered toolchain paths (nvm, rustup, pyenv, mise, /opt, /nix/store, etc.)
        for tc in &self.toolchain_ro_paths {
            if tc.exists() {
                let s = tc.to_string_lossy().to_string();
                args.push("--ro-bind".to_string());
                args.push(s.clone());
                args.push(s);
            }
        }

        // 3. Additional user-configured RO/RW mounts
        for (src, dest) in &self.extra_ro_binds {
            if src.exists() {
                args.push("--ro-bind".to_string());
                args.push(src.to_string_lossy().to_string());
                args.push(dest.to_string_lossy().to_string());
            }
        }
        for (src, dest) in &self.extra_rw_binds {
            if src.exists() {
                args.push("--bind".to_string());
                args.push(src.to_string_lossy().to_string());
                args.push(dest.to_string_lossy().to_string());
            }
        }

        // 4. Scoped package manager cache directories
        for cache in &self.cache_dirs {
            if cache.exists() {
                let cache_str = cache.to_string_lossy().to_string();
                args.push("--bind".to_string());
                args.push(cache_str.clone());
                args.push(cache_str);
            }
        }

        // 5. Project directory (read-write)
        let proj_str = self.project_dir.to_string_lossy().to_string();
        args.push("--bind".to_string());
        args.push(proj_str.clone());
        args.push(proj_str.clone());

        // 6. Mask sensitive paths LAST so project-internal / cache-internal secrets are never unmasked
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

        // 7. Mount host proxy Unix socket into isolated netns if configured
        let inner_uds = "/run/safepkg/proxy.sock";
        if let Some(ref uds) = self.uds_proxy_socket {
            args.push("--dir".to_string());
            args.push("/run/safepkg".to_string());
            args.push("--bind".to_string());
            args.push(uds.to_string_lossy().to_string());
            args.push(inner_uds.to_string());
        }

        args.push("--chdir".to_string());
        args.push(proj_str);

        // 8. Clean environment + inject allowed variables
        args.push("--clearenv".to_string());
        for (k, v) in &self.env_vars {
            args.push("--setenv".to_string());
            args.push(k.clone());
            args.push(v.clone());
        }

        if let Some(port) = self.proxy_port {
            if self.uds_proxy_socket.is_none() {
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
                    args.push((*var).to_string());
                    args.push(proxy_url.clone());
                }
            }
        }

        // 9. Target execution (either via internal LSM/seccomp/relay init or direct command)
        if self.use_internal_init {
            if let Ok(exe) = std::env::current_exe() {
                let init_bin = "/run/safepkg/safepkg-init";
                args.push("--dir".to_string());
                args.push("/run/safepkg".to_string());
                args.push("--ro-bind".to_string());
                args.push(exe.to_string_lossy().to_string());
                args.push(init_bin.to_string());
                args.push("--".to_string());
                args.push(init_bin.to_string());
                args.extend(self.build_internal_init_args(
                    target_cmd,
                    self.uds_proxy_socket.as_ref().map(|_| Path::new(inner_uds)),
                    true,
                ));
                return Ok(args);
            }
        }

        args.push("--".to_string());
        args.extend(target_cmd.iter().cloned());

        Ok(args)
    }

    fn build_internal_init_args(
        &self,
        target_cmd: &[String],
        relay_uds: Option<&Path>,
        inside_bwrap: bool,
    ) -> Vec<String> {
        let mut init_args = vec!["--internal-init".to_string()];

        if let Some(uds) = relay_uds {
            init_args.push("--relay-uds".to_string());
            init_args.push(uds.to_string_lossy().to_string());
        }

        if self.max_memory_mb > 0 {
            init_args.push("--max-mem-mb".to_string());
            init_args.push(self.max_memory_mb.to_string());
        }

        // Landlock allowlists
        let mut ro_paths = Self::system_ro_paths();
        ro_paths.extend(self.toolchain_ro_paths.iter().cloned());
        for (src, dest) in &self.extra_ro_binds {
            ro_paths.push(if inside_bwrap {
                dest.clone()
            } else {
                src.clone()
            });
        }
        if inside_bwrap {
            ro_paths.push(PathBuf::from("/etc/resolv.conf"));
            ro_paths.push(PathBuf::from("/proc"));
            ro_paths.push(PathBuf::from("/run/safepkg"));
        }
        for ro in ro_paths {
            if ro.exists() || inside_bwrap {
                init_args.push("--ro".to_string());
                init_args.push(ro.to_string_lossy().to_string());
            }
        }

        let mut rw_paths = vec![self.project_dir.clone(), PathBuf::from("/tmp")];
        if inside_bwrap {
            rw_paths.push(PathBuf::from("/dev"));
            rw_paths.push(PathBuf::from("/run"));
        } else {
            // Host fallback needs device nodes RW without exposing unrelated /dev devices
            for dev in &[
                "/dev/null",
                "/dev/zero",
                "/dev/urandom",
                "/dev/tty",
                "/dev/pts",
            ] {
                if Path::new(dev).exists() {
                    rw_paths.push(PathBuf::from(dev));
                }
            }
        }
        rw_paths.extend(self.cache_dirs.iter().cloned());
        for (src, dest) in &self.extra_rw_binds {
            rw_paths.push(if inside_bwrap {
                dest.clone()
            } else {
                src.clone()
            });
        }
        for rw in rw_paths {
            init_args.push("--rw".to_string());
            init_args.push(rw.to_string_lossy().to_string());
        }

        if !self.allow_network {
            init_args.push("--restrict-net".to_string());
        } else if self.uds_proxy_socket.is_none() {
            if let Some(port) = self.proxy_port {
                init_args.push("--restrict-net".to_string());
                init_args.push("--allow-net-port".to_string());
                init_args.push(port.to_string());
            }
        }

        init_args.push("--".to_string());
        init_args.extend(target_cmd.iter().cloned());
        init_args
    }

    /// Executes synchronously without abort channel (convenience wrapper).
    pub fn execute(&self, target_cmd: &[String]) -> Result<ExitStatus> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (_tx, rx) = watch::channel(false);
        let outcome = rt.block_on(self.execute_monitored(target_cmd, rx))?;
        Ok(outcome.status)
    }

    /// Executes the sandboxed command asynchronously with live policy abort, timeout, and signal forwarding.
    pub async fn execute_monitored(
        &self,
        target_cmd: &[String],
        mut abort_rx: watch::Receiver<bool>,
    ) -> Result<ExecutionOutcome> {
        let (driver, program, args, clear_host_env) = match self.resolve_driver_command(target_cmd)
        {
            Ok(res) => res,
            Err(err) => return Err(err),
        };

        let mut cmd = tokio::process::Command::new(&program);
        cmd.args(&args);
        if clear_host_env {
            cmd.env_clear();
            cmd.envs(self.env_vars.iter().map(|(k, v)| (k.as_str(), v.as_str())));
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
                    cmd.env(var, &proxy_url);
                }
            }
            cmd.current_dir(&self.project_dir);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn sandbox process {:?}", program))?;

        let timeout_fut = async {
            if self.timeout_secs > 0 {
                tokio::time::sleep(Duration::from_secs(self.timeout_secs)).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::pin!(timeout_fut);

        tokio::select! {
            wait_res = child.wait() => {
                let status = wait_res.context("Failed waiting for sandboxed process")?;
                Ok(ExecutionOutcome {
                    status,
                    aborted_by_policy: false,
                    timed_out: false,
                    driver,
                })
            }
            _ = abort_rx.changed() => {
                if *abort_rx.borrow() {
                    let _ = child.kill().await;
                    let status = child.wait().await.context("Failed reaping aborted child")?;
                    return Ok(ExecutionOutcome {
                        status,
                        aborted_by_policy: true,
                        timed_out: false,
                        driver,
                    });
                }
                let status = child.wait().await.context("Failed waiting for child")?;
                Ok(ExecutionOutcome {
                    status,
                    aborted_by_policy: false,
                    timed_out: false,
                    driver,
                })
            }
            _ = &mut timeout_fut => {
                let _ = child.kill().await;
                let status = child.wait().await.context("Failed reaping timed-out child")?;
                Ok(ExecutionOutcome {
                    status,
                    aborted_by_policy: false,
                    timed_out: true,
                    driver,
                })
            }
            _ = tokio::signal::ctrl_c() => {
                let _ = child.kill().await;
                let status = child.wait().await.context("Failed reaping interrupted child")?;
                Ok(ExecutionOutcome {
                    status,
                    aborted_by_policy: false,
                    timed_out: false,
                    driver,
                })
            }
        }
    }

    fn resolve_driver_command(
        &self,
        target_cmd: &[String],
    ) -> Result<(DriverKind, PathBuf, Vec<String>, bool)> {
        if let Ok(bwrap_path) = which_bwrap() {
            if probe_bwrap_userns(&bwrap_path) {
                let args = self.build_bwrap_args(target_cmd)?;
                return Ok((DriverKind::Bubblewrap, bwrap_path, args, false));
            }
            if !self.fallback_lsm {
                bail!(
                    "bubblewrap (`bwrap`) cannot create user namespaces in this environment \
                     (common in unprivileged Docker or Ubuntu 24.04 AppArmor). \
                     Re-run with --fallback-lsm to enforce Landlock+seccomp without namespaces, \
                     or enable unprivileged userns."
                );
            }
        } else if !self.fallback_lsm {
            bail!(
                "bubblewrap (`bwrap`) not found. Install bubblewrap or pass --fallback-lsm \
                 to use Landlock+seccomp without mount/network namespaces."
            );
        }

        let exe =
            std::env::current_exe().context("Cannot locate current executable for LSM fallback")?;
        let args = self.build_internal_init_args(target_cmd, None, false);
        Ok((DriverKind::NativeLsmFallback, exe, args, true))
    }
}

/// Discovers non-system toolchain directories (nvm, fnm, pyenv, rustup, mise, /opt, /nix/store)
/// from `$PATH` and `$HOME` so real developer setups work inside the sandbox.
pub fn discover_toolchain_paths() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let system_prefixes = ["/usr", "/bin", "/sbin", "/lib", "/lib64"];
    let home_dir = std::env::var("HOME").ok().map(PathBuf::from);

    if let Some(ref h) = home_dir {
        for rel in &[
            ".nvm",
            ".fnm",
            ".volta",
            ".pyenv",
            ".rustup",
            ".cargo/bin",
            ".local/share/mise",
            ".local/share/fnm",
            ".local/bin",
            ".bun/bin",
        ] {
            let candidate = h.join(rel);
            if candidate.exists() {
                candidates.push(candidate);
            }
        }
    }

    for global in &["/opt", "/nix/store", "/home/linuxbrew/.linuxbrew"] {
        let p = PathBuf::from(global);
        if p.exists() {
            candidates.push(p);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for entry in std::env::split_paths(&path_var) {
            if !entry.exists() {
                continue;
            }
            let Ok(canon) = entry.canonicalize() else {
                continue;
            };
            let s = canon.to_string_lossy();
            let is_system = system_prefixes
                .iter()
                .any(|p| s == *p || s.starts_with(&format!("{}/", p)));
            if is_system {
                continue;
            }
            // Never auto-mount ~/.config or secret home subdirs discovered via PATH
            if let Some(ref h) = home_dir {
                if canon.starts_with(h.join(".config"))
                    || canon.starts_with(h.join(".ssh"))
                    || canon.starts_with(h.join(".aws"))
                    || canon.starts_with(h.join(".gnupg"))
                {
                    continue;
                }
            }
            candidates.push(canon);
        }
    }

    // Canonicalize and deduplicate child paths already covered by a parent directory
    let mut normalized: Vec<PathBuf> = Vec::new();
    for c in candidates {
        let canon = c.canonicalize().unwrap_or(c);
        if !normalized.contains(&canon) {
            normalized.push(canon);
        }
    }
    normalized.sort_by_key(|p| p.components().count());

    let mut deduped: Vec<PathBuf> = Vec::new();
    for p in normalized {
        if !deduped.iter().any(|parent| p.starts_with(parent)) {
            deduped.push(p);
        }
    }
    deduped
}

/// Entrypoint executed inside the sandbox (`safepkg --internal-init ...`) BEFORE any multi-threaded
/// runtime starts, ensuring `fork()` for the UDS relay is 100% async-signal-safe.
pub fn run_internal_init(raw_args: &[String]) -> Result<()> {
    let mut relay_uds: Option<PathBuf> = None;
    let mut max_mem_mb: u64 = 0;
    let mut ro_paths: Vec<PathBuf> = Vec::new();
    let mut rw_paths: Vec<PathBuf> = Vec::new();
    let mut allow_ports: Vec<u16> = Vec::new();
    let mut restrict_net = false;

    let mut i = 0;
    let mut target_start = None;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--" => {
                target_start = Some(i + 1);
                break;
            }
            "--relay-uds" => {
                i += 1;
                relay_uds = raw_args.get(i).map(PathBuf::from);
            }
            "--max-mem-mb" => {
                i += 1;
                if let Some(v) = raw_args.get(i) {
                    max_mem_mb = v.parse().unwrap_or(0);
                }
            }
            "--ro" => {
                i += 1;
                if let Some(v) = raw_args.get(i) {
                    ro_paths.push(PathBuf::from(v));
                }
            }
            "--rw" => {
                i += 1;
                if let Some(v) = raw_args.get(i) {
                    rw_paths.push(PathBuf::from(v));
                }
            }
            "--allow-net-port" => {
                i += 1;
                if let Some(v) = raw_args.get(i) {
                    if let Ok(p) = v.parse::<u16>() {
                        allow_ports.push(p);
                    }
                }
            }
            "--restrict-net" => {
                restrict_net = true;
            }
            _ => {}
        }
        i += 1;
    }

    let start = target_start.context("Missing `--` separator in --internal-init")?;
    let target_cmd = &raw_args[start..];
    if target_cmd.is_empty() {
        bail!("Missing target command in --internal-init");
    }

    // 1. Spawn loopback->UDS proxy relay if configured (must happen before Landlock/seccomp)
    if let Some(ref uds) = relay_uds {
        let port = relay::spawn_loopback_to_uds_relay(uds)?;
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
            std::env::set_var(var, &proxy_url);
        }
        if restrict_net {
            allow_ports.push(port);
        }
    }

    // 2. Apply resource limits (disable core dumps to avoid secret leakage)
    unsafe {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);

        if max_mem_mb > 0 {
            let bytes = max_mem_mb.saturating_mul(1024 * 1024);
            let mem_lim = libc::rlimit {
                rlim_cur: bytes,
                rlim_max: bytes,
            };
            let _ = libc::setrlimit(libc::RLIMIT_AS, &mem_lim);
        }
    }

    // 3. Enforce Landlock LSM + Seccomp-BPF
    let _ = landlock::enforce_landlock(&ro_paths, &rw_paths, &allow_ports, restrict_net)?;
    seccomp::enforce_seccomp()?;

    // 4. Replace init process image with target command via execvp
    let c_prog = CString::new(target_cmd[0].as_bytes())?;
    let c_args: Vec<CString> = target_cmd
        .iter()
        .map(|s| CString::new(s.as_bytes()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    unsafe {
        libc::execvp(c_prog.as_ptr(), ptrs.as_ptr());
    }
    let err = std::io::Error::last_os_error();
    bail!("execvp({:?}) failed inside sandbox: {}", target_cmd[0], err);
}

pub fn which_bwrap() -> Result<PathBuf> {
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
    bail!("bubblewrap (`bwrap`) executable not found in PATH or /usr/bin/bwrap.")
}

pub fn probe_bwrap_userns(bwrap_path: &Path) -> bool {
    let mut test_args = vec!["--unshare-all".to_string()];
    if Path::new("/usr").exists() {
        test_args.extend(["--ro-bind".into(), "/usr".into(), "/usr".into()]);
    }
    for link in &["/bin", "/lib", "/lib64"] {
        let p = Path::new(link);
        if let Ok(target) = std::fs::read_link(p) {
            test_args.extend([
                "--symlink".into(),
                target.to_string_lossy().to_string(),
                (*link).into(),
            ]);
        } else if p.is_dir() {
            test_args.extend(["--ro-bind".into(), (*link).into(), (*link).into()]);
        }
    }
    let true_bin = if Path::new("/usr/bin/true").exists() {
        "/usr/bin/true"
    } else {
        "/bin/true"
    };
    test_args.extend([
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--".into(),
        true_bin.into(),
    ]);

    std::process::Command::new(bwrap_path)
        .args(&test_args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bwrap_args_mount_order_masks_after_project_bind() {
        let tmp = std::env::temp_dir().join(format!("safepkg_sbx_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let env_file = tmp.join(".env");
        std::fs::write(&env_file, "SECRET=123").unwrap();

        let mut cfg = SandboxConfig::new(&tmp);
        cfg.use_internal_init = false;
        cfg.allow_network = false;
        cfg.masked_paths.push(env_file.clone());
        cfg.env_vars.push(("PATH".into(), "/usr/bin".into()));

        let target = vec!["npm".to_string(), "install".to_string()];
        let args = cfg.build_bwrap_args(&target).expect("Build args");

        let proj_str = tmp.to_string_lossy().to_string();
        let env_str = env_file.to_string_lossy().to_string();

        let proj_pos = args.iter().position(|a| a == &proj_str).unwrap();
        let mask_pos = args.iter().position(|a| a == &env_str).unwrap();
        assert!(
            mask_pos > proj_pos,
            "Masked path inside project_dir must be mounted AFTER project_dir bind"
        );
        assert!(!args.contains(&"--share-net".to_string()));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_bwrap_uds_keeps_network_unshared() {
        let mut cfg = SandboxConfig::new("/tmp");
        cfg.use_internal_init = false;
        cfg.allow_network = true;
        cfg.uds_proxy_socket = Some(PathBuf::from("/tmp/fake.sock"));

        let args = cfg.build_bwrap_args(&["npm".into()]).unwrap();
        assert!(!args.contains(&"--share-net".to_string()));
        assert!(args.contains(&"/run/safepkg/proxy.sock".to_string()));
    }
}
