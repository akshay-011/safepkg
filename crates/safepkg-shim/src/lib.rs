use anyhow::{bail, Context, Result};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const DEFAULT_SHIM_COMMANDS: &[&str] = &[
    "npm", "npx", "yarn", "pnpm", "bun", "pip", "pip3", "uv", "poetry", "cargo",
];

/// Returns the canonical SafePkg shim directory (`$XDG_DATA_HOME/safepkg/shims` or `~/.local/share/safepkg/shims`).
pub fn default_shim_dir() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("safepkg").join("shims"));
        }
    }
    let home = std::env::var("HOME").context("HOME environment variable not set")?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("safepkg")
        .join("shims"))
}

/// Installs symlink shims pointing to `safepkg_bin` for transparent `PATH` interception.
pub fn install_shims(
    safepkg_bin: &Path,
    shim_dir: &Path,
    commands: &[&str],
) -> Result<Vec<PathBuf>> {
    if !safepkg_bin.exists() {
        bail!("SafePkg binary {:?} does not exist", safepkg_bin);
    }
    std::fs::create_dir_all(shim_dir)
        .with_context(|| format!("Failed creating shim directory {:?}", shim_dir))?;

    let mut installed = Vec::new();
    for cmd in commands {
        let link_path = shim_dir.join(cmd);
        if link_path.exists() || std::fs::symlink_metadata(&link_path).is_ok() {
            std::fs::remove_file(&link_path)
                .with_context(|| format!("Failed replacing existing shim {:?}", link_path))?;
        }
        std::os::unix::fs::symlink(safepkg_bin, &link_path)
            .with_context(|| format!("Failed creating symlink {:?}", link_path))?;
        installed.push(link_path);
    }

    Ok(installed)
}

/// Removes SafePkg shims from `shim_dir`.
pub fn uninstall_shims(shim_dir: &Path, commands: &[&str]) -> Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    if !shim_dir.exists() {
        return Ok(removed);
    }
    for cmd in commands {
        let link_path = shim_dir.join(cmd);
        if std::fs::symlink_metadata(&link_path).is_ok() {
            std::fs::remove_file(&link_path)
                .with_context(|| format!("Failed removing shim {:?}", link_path))?;
            removed.push(link_path);
        }
    }
    Ok(removed)
}

/// Resolves the underlying real binary for `cmd_name`, explicitly skipping `shim_dir` to avoid recursion.
pub fn resolve_real_binary(cmd_name: &str, shim_dir: Option<&Path>) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let canonical_shim = shim_dir.and_then(|d| d.canonicalize().ok());

    for dir in std::env::split_paths(&path_var) {
        if let Some(sd) = shim_dir {
            if dir == sd {
                continue;
            }
        }
        if let Some(ref csd) = canonical_shim {
            if let Ok(cd) = dir.canonicalize() {
                if &cd == csd {
                    continue;
                }
            }
        }

        let candidate = dir.join(cmd_name);
        if let Ok(meta) = std::fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return Some(candidate);
            }
        }
    }

    None
}

/// Checks if `shim_dir` is currently active ahead of system binaries in `PATH`.
pub fn is_shim_dir_on_path(shim_dir: &Path) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    let canonical_shim = shim_dir.canonicalize().ok();
    for dir in std::env::split_paths(&path_var) {
        if dir == shim_dir {
            return true;
        }
        if let (Some(ref cs), Ok(cd)) = (&canonical_shim, dir.canonicalize()) {
            if &cd == cs {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_install_resolve_and_uninstall_shims() {
        let tmp = std::env::temp_dir().join(format!("safepkg_shim_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let shim_dir = tmp.join("shims");
        let fake_bin = tmp.join("safepkg");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();

        let installed = install_shims(&fake_bin, &shim_dir, &["npm", "cargo"]).unwrap();
        assert_eq!(installed.len(), 2);
        assert!(shim_dir.join("npm").exists());

        // Real binary lookup skipping `shim_dir` should find `sh` from host PATH
        let sh = resolve_real_binary("sh", Some(&shim_dir));
        assert!(sh.is_some());

        let removed = uninstall_shims(&shim_dir, &["npm", "cargo"]).unwrap();
        assert_eq!(removed.len(), 2);
        assert!(!shim_dir.join("npm").exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
