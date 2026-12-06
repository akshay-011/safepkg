use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;

const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

struct FdGuard(RawFd);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// Queries the running Linux kernel for the supported Landlock ABI version.
pub fn landlock_abi_version() -> Option<i32> {
    let ver = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ver > 0 {
        Some(ver as i32)
    } else {
        None
    }
}

fn file_only_mask(access: u64) -> u64 {
    access & (FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE)
}

fn add_path_rule(ruleset_fd: RawFd, path: &Path, access: u64) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let effective_access = if path.is_dir() {
        access
    } else {
        file_only_mask(access)
    };
    if effective_access == 0 {
        return Ok(());
    }

    let c_path = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("Invalid NUL byte in path {:?}", path))?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Ok(());
    }
    let _fd_guard = FdGuard(fd);

    let attr = LandlockPathBeneathAttr {
        allowed_access: effective_access,
        parent_fd: fd,
    };

    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &attr as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        // Skip paths whose filesystem doesn't support Landlock (e.g. some special proc/dev nodes)
        if err.raw_os_error() == Some(libc::EBADF) {
            return Ok(());
        }
        bail!("landlock_add_rule failed for {:?}: {}", path, err);
    }

    Ok(())
}

/// Enforces Landlock filesystem and optional TCP port restrictions on the current process.
///
/// Returns `Ok(Some(abi))` if applied, `Ok(None)` if Landlock is unsupported on this kernel.
pub fn enforce_landlock(
    ro_paths: &[impl AsRef<Path>],
    rw_paths: &[impl AsRef<Path>],
    allowed_tcp_connect_ports: &[u16],
    restrict_network: bool,
) -> Result<Option<i32>> {
    let Some(abi) = landlock_abi_version() else {
        return Ok(None);
    };

    let mut handled_fs = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;

    if abi >= 2 {
        handled_fs |= FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= FS_TRUNCATE;
    }

    let handled_net = if abi >= 4 && restrict_network {
        NET_BIND_TCP | NET_CONNECT_TCP
    } else {
        0
    };

    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
    };

    let attr_size = if abi >= 4 {
        std::mem::size_of::<LandlockRulesetAttr>()
    } else {
        std::mem::size_of::<u64>()
    };

    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        bail!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let ruleset_guard = FdGuard(ruleset_fd as RawFd);

    let ro_access = handled_fs & (FS_EXECUTE | FS_READ_FILE | FS_READ_DIR);
    let rw_access = handled_fs;

    for p in ro_paths {
        add_path_rule(ruleset_guard.0, p.as_ref(), ro_access)?;
    }
    for p in rw_paths {
        add_path_rule(ruleset_guard.0, p.as_ref(), rw_access)?;
    }

    if abi >= 4 && restrict_network {
        for &port in allowed_tcp_connect_ports {
            let net_attr = LandlockNetPortAttr {
                allowed_access: NET_CONNECT_TCP,
                port: u64::from(port),
            };
            let rc = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_guard.0,
                    LANDLOCK_RULE_NET_PORT,
                    &net_attr as *const LandlockNetPortAttr,
                    0u32,
                )
            };
            if rc < 0 {
                bail!(
                    "landlock_add_rule(NET_PORT={}) failed: {}",
                    port,
                    std::io::Error::last_os_error()
                );
            }
        }
    }

    let no_new_privs = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if no_new_privs != 0 {
        bail!(
            "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let restrict_rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_guard.0, 0u32) };
    if restrict_rc < 0 {
        bail!(
            "landlock_restrict_self failed: {}",
            std::io::Error::last_os_error()
        );
    }

    Ok(Some(abi))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_landlock_abi_query_does_not_panic() {
        let ver = landlock_abi_version();
        if let Some(v) = ver {
            assert!(v >= 1);
        }
    }
}
