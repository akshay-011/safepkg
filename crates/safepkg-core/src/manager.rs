use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageManager {
    Npm,
    Yarn,
    Pnpm,
    Pip,
    Cargo,
    Unknown(String),
}

impl PackageManager {
    pub fn from_command(cmd: &str) -> Self {
        let binary_name = std::path::Path::new(cmd)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(cmd);

        match binary_name {
            "npm" | "npx" => PackageManager::Npm,
            "yarn" => PackageManager::Yarn,
            "pnpm" => PackageManager::Pnpm,
            "pip" | "pip3" => PackageManager::Pip,
            "cargo" => PackageManager::Cargo,
            other => PackageManager::Unknown(other.to_string()),
        }
    }

    /// Returns standard user cache directory for this package manager.
    pub fn default_cache_dir(&self) -> Option<PathBuf> {
        let home = std::env::var("HOME").ok()?;
        let home_path = PathBuf::from(home);

        match self {
            PackageManager::Npm => Some(home_path.join(".npm")),
            PackageManager::Yarn => Some(home_path.join(".cache").join("yarn")),
            PackageManager::Pnpm => Some(home_path.join(".local").join("share").join("pnpm")),
            PackageManager::Pip => Some(home_path.join(".cache").join("pip")),
            PackageManager::Cargo => Some(home_path.join(".cargo")),
            PackageManager::Unknown(_) => None,
        }
    }

    /// Checks if the args indicate an installation or dependency modification command.
    pub fn is_install_command(&self, args: &[String]) -> bool {
        if args.len() <= 1 {
            return false;
        }

        let subcmd = &args[1];
        match self {
            PackageManager::Npm | PackageManager::Pnpm | PackageManager::Yarn => {
                matches!(
                    subcmd.as_str(),
                    "install" | "i" | "add" | "update" | "up" | "ci"
                )
            }
            PackageManager::Pip => matches!(subcmd.as_str(), "install"),
            PackageManager::Cargo => matches!(subcmd.as_str(), "build" | "install" | "update"),
            PackageManager::Unknown(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_manager() {
        assert_eq!(PackageManager::from_command("npm"), PackageManager::Npm);
        assert_eq!(PackageManager::from_command("/usr/bin/npm"), PackageManager::Npm);
        assert_eq!(PackageManager::from_command("pip3"), PackageManager::Pip);
        assert_eq!(PackageManager::from_command("cargo"), PackageManager::Cargo);
    }

    #[test]
    fn test_is_install_command() {
        let npm = PackageManager::Npm;
        assert!(npm.is_install_command(&["npm".into(), "install".into()]));
        assert!(npm.is_install_command(&["npm".into(), "i".into(), "express".into()]));
        assert!(!npm.is_install_command(&["npm".into(), "test".into()]));
        assert!(!npm.is_install_command(&["npm".into(), "run".into(), "build".into()]));
    }
}
