use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageManager {
    Npm,
    Yarn,
    Pnpm,
    Bun,
    Pip,
    Uv,
    Poetry,
    Cargo,
    Deno,
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionPlan {
    /// Run a single command, either offline (`needs_network = false`) or through the UDS proxy.
    SinglePhase {
        cmd: Vec<String>,
        needs_network: bool,
        reason: String,
    },
    /// Split fetch (networked via UDS proxy) from build/lifecycle execution (total air-gap).
    TwoPhase {
        fetch_cmd: Vec<String>,
        build_cmd: Vec<String>,
        /// Optional temporary wheelhouse directory path placeholder (for pip).
        uses_wheelhouse: bool,
        description: String,
    },
}

impl PackageManager {
    pub fn from_command(cmd: &str) -> Self {
        let binary_name = Path::new(cmd)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(cmd);

        match binary_name {
            "npm" | "npx" => PackageManager::Npm,
            "yarn" => PackageManager::Yarn,
            "pnpm" => PackageManager::Pnpm,
            "bun" | "bunx" => PackageManager::Bun,
            "pip" | "pip3" => PackageManager::Pip,
            "uv" => PackageManager::Uv,
            "poetry" => PackageManager::Poetry,
            "cargo" => PackageManager::Cargo,
            "deno" => PackageManager::Deno,
            other => PackageManager::Unknown(other.to_string()),
        }
    }

    /// Returns scoped cache directories safe to mount into the sandbox.
    ///
    /// Note: For Cargo, only `registry` and `git` are returned — never `~/.cargo` itself,
    /// which contains `credentials.toml` and `~/.cargo/bin`.
    pub fn safe_cache_dirs(&self) -> Vec<PathBuf> {
        let Ok(home) = std::env::var("HOME") else {
            return Vec::new();
        };
        let home_path = PathBuf::from(home);

        match self {
            PackageManager::Npm => vec![home_path.join(".npm")],
            PackageManager::Yarn => vec![home_path.join(".cache").join("yarn")],
            PackageManager::Pnpm => vec![
                home_path.join(".local").join("share").join("pnpm"),
                home_path.join(".cache").join("pnpm"),
            ],
            PackageManager::Bun => vec![home_path.join(".bun").join("install").join("cache")],
            PackageManager::Pip => vec![home_path.join(".cache").join("pip")],
            PackageManager::Uv => vec![home_path.join(".cache").join("uv")],
            PackageManager::Poetry => vec![home_path.join(".cache").join("pypoetry")],
            PackageManager::Cargo => vec![
                home_path.join(".cargo").join("registry"),
                home_path.join(".cargo").join("git"),
            ],
            PackageManager::Deno => vec![home_path.join(".cache").join("deno")],
            PackageManager::Unknown(_) => Vec::new(),
        }
    }

    /// Backward-compatible helper returning the primary safe cache dir if any.
    pub fn default_cache_dir(&self) -> Option<PathBuf> {
        self.safe_cache_dirs().into_iter().next()
    }

    /// Locates the first positional subcommand index, skipping leading flags (`-v`, `--prefix <dir>`, etc.).
    pub fn find_subcommand_index(&self, args: &[String]) -> Option<usize> {
        let mut i = 1;
        while i < args.len() {
            let arg = &args[i];
            if arg == "--" {
                return None;
            }
            if arg.starts_with('-') {
                // Flags that consume a separate value token when written without '='
                let takes_value = !arg.contains('=')
                    && matches!(
                        arg.as_str(),
                        "--prefix"
                            | "-C"
                            | "--manifest-path"
                            | "--target-dir"
                            | "--color"
                            | "--cwd"
                            | "--directory"
                            | "--python"
                            | "--cache-dir"
                    );
                i += if takes_value { 2 } else { 1 };
                continue;
            }
            return Some(i);
        }
        None
    }

    /// Checks if the command triggers package downloads or dependency installation.
    pub fn is_install_command(&self, args: &[String]) -> bool {
        let Some(idx) = self.find_subcommand_index(args) else {
            return false;
        };
        let subcmd = args[idx].as_str();

        match self {
            PackageManager::Npm
            | PackageManager::Pnpm
            | PackageManager::Yarn
            | PackageManager::Bun => {
                matches!(
                    subcmd,
                    "install" | "i" | "add" | "update" | "up" | "ci" | "dlx"
                )
            }
            PackageManager::Pip => matches!(subcmd, "install" | "download"),
            PackageManager::Uv => {
                if subcmd == "sync" {
                    return true;
                }
                if subcmd == "pip" {
                    return args
                        .get(idx + 1)
                        .map(|s| matches!(s.as_str(), "install" | "sync" | "compile"))
                        .unwrap_or(false);
                }
                false
            }
            PackageManager::Poetry => matches!(subcmd, "install" | "add" | "update"),
            PackageManager::Cargo => {
                matches!(
                    subcmd,
                    "fetch" | "build" | "test" | "check" | "clippy" | "run" | "install" | "update"
                )
            }
            PackageManager::Deno => matches!(subcmd, "cache" | "install"),
            PackageManager::Unknown(_) => false,
        }
    }

    /// Compiles a concrete single-phase or two-phase execution plan.
    pub fn build_execution_plan(
        &self,
        args: &[String],
        force_offline: bool,
        allow_during_build: bool,
        single_phase: bool,
        wheelhouse_dir: Option<&Path>,
    ) -> ExecutionPlan {
        if force_offline || has_flag(args, &["--offline", "--no-index"]) {
            return ExecutionPlan::SinglePhase {
                cmd: args.to_vec(),
                needs_network: false,
                reason: "Offline mode requested".to_string(),
            };
        }

        let is_install = self.is_install_command(args);
        if !is_install {
            return ExecutionPlan::SinglePhase {
                cmd: args.to_vec(),
                needs_network: allow_during_build,
                reason: if allow_during_build {
                    "Non-install command with allow_during_build=true".to_string()
                } else {
                    "Non-install command air-gapped by default".to_string()
                },
            };
        }

        if single_phase || allow_during_build {
            return ExecutionPlan::SinglePhase {
                cmd: args.to_vec(),
                needs_network: true,
                reason: "Single-phase execution requested".to_string(),
            };
        }

        let Some(sub_idx) = self.find_subcommand_index(args) else {
            return ExecutionPlan::SinglePhase {
                cmd: args.to_vec(),
                needs_network: true,
                reason: "No subcommand detected".to_string(),
            };
        };
        let subcmd = args[sub_idx].as_str();

        match self {
            PackageManager::Npm | PackageManager::Pnpm => {
                if has_flag(args, &["--ignore-scripts"]) {
                    return ExecutionPlan::SinglePhase {
                        cmd: args.to_vec(),
                        needs_network: true,
                        reason: "Scripts already disabled via --ignore-scripts".to_string(),
                    };
                }
                if matches!(subcmd, "install" | "i" | "ci" | "add") {
                    let mut fetch_cmd = args.to_vec();
                    fetch_cmd.insert(sub_idx + 1, "--ignore-scripts".to_string());

                    let mut build_cmd = vec![args[0].clone()];
                    // Preserve leading options such as --prefix before rebuild
                    build_cmd.extend(args[1..sub_idx].iter().cloned());
                    build_cmd.push("rebuild".to_string());

                    return ExecutionPlan::TwoPhase {
                        fetch_cmd,
                        build_cmd,
                        uses_wheelhouse: false,
                        description: format!(
                            "Phase 1: {} {} --ignore-scripts (proxy) -> Phase 2: {} rebuild (air-gap)",
                            args[0], subcmd, args[0]
                        ),
                    };
                }
            }
            PackageManager::Pip => {
                if subcmd == "install" && !has_flag(args, &["-e", "--editable"]) {
                    if let Some(wh) = wheelhouse_dir {
                        let wh_str = wh.to_string_lossy().to_string();
                        let tail = &args[sub_idx + 1..];

                        let mut fetch_cmd = vec![args[0].clone()];
                        fetch_cmd.extend(args[1..sub_idx].iter().cloned());
                        fetch_cmd.push("download".to_string());
                        fetch_cmd.push("-d".to_string());
                        fetch_cmd.push(wh_str.clone());
                        fetch_cmd.extend(tail.iter().cloned());

                        let mut build_cmd = vec![args[0].clone()];
                        build_cmd.extend(args[1..sub_idx].iter().cloned());
                        build_cmd.push("install".to_string());
                        build_cmd.push("--no-index".to_string());
                        build_cmd.push("--find-links".to_string());
                        build_cmd.push(wh_str);
                        build_cmd.extend(tail.iter().cloned());

                        return ExecutionPlan::TwoPhase {
                            fetch_cmd,
                            build_cmd,
                            uses_wheelhouse: true,
                            description: "Phase 1: pip download (proxy) -> Phase 2: pip install --no-index (air-gap)".to_string(),
                        };
                    }
                }
            }
            PackageManager::Cargo => {
                if matches!(subcmd, "build" | "test" | "check" | "clippy" | "run") {
                    let mut fetch_cmd = vec![args[0].clone(), "fetch".to_string()];
                    // Forward manifest-path / locked / frozen flags to cargo fetch
                    let mut i = 1;
                    while i < args.len() {
                        if args[i] == "--locked" || args[i] == "--frozen" {
                            fetch_cmd.push(args[i].clone());
                        } else if args[i] == "--manifest-path" {
                            if let Some(val) = args.get(i + 1) {
                                fetch_cmd.push("--manifest-path".to_string());
                                fetch_cmd.push(val.clone());
                                i += 1;
                            }
                        } else if args[i].starts_with("--manifest-path=") {
                            fetch_cmd.push(args[i].clone());
                        }
                        i += 1;
                    }

                    let mut build_cmd = args.to_vec();
                    let sep_pos = build_cmd.iter().position(|a| a == "--");
                    let insert_at = sep_pos.unwrap_or(build_cmd.len());
                    build_cmd.insert(insert_at, "--offline".to_string());

                    return ExecutionPlan::TwoPhase {
                        fetch_cmd,
                        build_cmd,
                        uses_wheelhouse: false,
                        description: format!(
                            "Phase 1: cargo fetch (proxy) -> Phase 2: cargo {} --offline (air-gap)",
                            subcmd
                        ),
                    };
                }
            }
            _ => {}
        }

        ExecutionPlan::SinglePhase {
            cmd: args.to_vec(),
            needs_network: true,
            reason: "Single-phase filtered network execution".to_string(),
        }
    }
}

fn has_flag(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|arg| flags.iter().any(|f| arg == f))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_manager() {
        assert_eq!(PackageManager::from_command("npm"), PackageManager::Npm);
        assert_eq!(
            PackageManager::from_command("/usr/bin/npm"),
            PackageManager::Npm
        );
        assert_eq!(PackageManager::from_command("pip3"), PackageManager::Pip);
        assert_eq!(PackageManager::from_command("uv"), PackageManager::Uv);
        assert_eq!(PackageManager::from_command("bun"), PackageManager::Bun);
        assert_eq!(PackageManager::from_command("cargo"), PackageManager::Cargo);
    }

    #[test]
    fn test_is_install_command_with_leading_flags() {
        let npm = PackageManager::Npm;
        assert!(npm.is_install_command(&["npm".into(), "install".into()]));
        assert!(npm.is_install_command(&[
            "npm".into(),
            "--prefix".into(),
            "./web".into(),
            "install".into()
        ]));
        assert!(npm.is_install_command(&["npm".into(), "i".into(), "express".into()]));
        assert!(!npm.is_install_command(&["npm".into(), "test".into()]));
        assert!(!npm.is_install_command(&["npm".into(), "run".into(), "build".into()]));

        let uv = PackageManager::Uv;
        assert!(uv.is_install_command(&[
            "uv".into(),
            "pip".into(),
            "install".into(),
            "flask".into()
        ]));
        assert!(uv.is_install_command(&["uv".into(), "sync".into()]));
    }

    #[test]
    fn test_two_phase_plans() {
        let npm = PackageManager::Npm;
        let plan =
            npm.build_execution_plan(&["npm".into(), "ci".into()], false, false, false, None);
        assert_eq!(
            plan,
            ExecutionPlan::TwoPhase {
                fetch_cmd: vec!["npm".into(), "ci".into(), "--ignore-scripts".into()],
                build_cmd: vec!["npm".into(), "rebuild".into()],
                uses_wheelhouse: false,
                description:
                    "Phase 1: npm ci --ignore-scripts (proxy) -> Phase 2: npm rebuild (air-gap)"
                        .into(),
            }
        );

        let cargo = PackageManager::Cargo;
        let cplan = cargo.build_execution_plan(
            &["cargo".into(), "build".into(), "--locked".into()],
            false,
            false,
            false,
            None,
        );
        assert_eq!(
            cplan,
            ExecutionPlan::TwoPhase {
                fetch_cmd: vec!["cargo".into(), "fetch".into(), "--locked".into()],
                build_cmd: vec![
                    "cargo".into(),
                    "build".into(),
                    "--locked".into(),
                    "--offline".into()
                ],
                uses_wheelhouse: false,
                description:
                    "Phase 1: cargo fetch (proxy) -> Phase 2: cargo build --offline (air-gap)"
                        .into(),
            }
        );

        let pip = PackageManager::Pip;
        let wh = PathBuf::from("/tmp/wh");
        let pplan = pip.build_execution_plan(
            &["pip".into(), "install".into(), "requests".into()],
            false,
            false,
            false,
            Some(&wh),
        );
        assert_eq!(
            pplan,
            ExecutionPlan::TwoPhase {
                fetch_cmd: vec![
                    "pip".into(),
                    "download".into(),
                    "-d".into(),
                    "/tmp/wh".into(),
                    "requests".into()
                ],
                build_cmd: vec![
                    "pip".into(),
                    "install".into(),
                    "--no-index".into(),
                    "--find-links".into(),
                    "/tmp/wh".into(),
                    "requests".into()
                ],
                uses_wheelhouse: true,
                description:
                    "Phase 1: pip download (proxy) -> Phase 2: pip install --no-index (air-gap)"
                        .into(),
            }
        );
    }

    #[test]
    fn test_cargo_cache_does_not_expose_root_cargo_dir() {
        let dirs = PackageManager::Cargo.safe_cache_dirs();
        assert!(!dirs.is_empty());
        for d in dirs {
            let name = d.file_name().unwrap().to_string_lossy();
            assert!(name == "registry" || name == "git");
        }
    }
}
