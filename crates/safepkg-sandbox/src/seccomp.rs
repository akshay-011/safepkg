use anyhow::{bail, Result};

const BPF_LD: u16 = 0x00;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const TARGET_AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const TARGET_AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

fn blocked_syscalls() -> Vec<u32> {
    let mut list = vec![
        libc::SYS_ptrace as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_init_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_bpf as u32,
        libc::SYS_mount as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_chroot as u32,
        libc::SYS_unshare as u32,
        libc::SYS_setns as u32,
        libc::SYS_keyctl as u32,
        libc::SYS_add_key as u32,
        libc::SYS_request_key as u32,
        libc::SYS_userfaultfd as u32,
        libc::SYS_personality as u32,
        libc::SYS_open_by_handle_at as u32,
        libc::SYS_name_to_handle_at as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_swapon as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_reboot as u32,
        libc::SYS_syslog as u32,
        libc::SYS_io_uring_setup as u32,
    ];
    #[cfg(target_arch = "x86_64")]
    {
        list.push(libc::SYS_kexec_file_load as u32);
    }
    list
}

/// Applies `PR_SET_NO_NEW_PRIVS` and a seccomp-bpf syscall denylist returning `EPERM`.
pub fn enforce_seccomp() -> Result<()> {
    let ret_eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32 & 0x0000_ffff);

    let mut filter = vec![
        // 1. Validate architecture to prevent x32/32-bit syscall number confusion
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4),
        bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, TARGET_AUDIT_ARCH, 1, 0),
        bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // 2. Load syscall number
        bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0),
    ];

    // 3. Deny dangerous syscalls with EPERM
    for nr in blocked_syscalls() {
        filter.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1));
        filter.push(bpf_stmt(BPF_RET | BPF_K, ret_eperm));
    }

    // 4. Allow remaining syscalls
    filter.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            bail!(
                "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        if libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const SockFprog,
        ) != 0
        {
            bail!(
                "prctl(PR_SET_SECCOMP) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    Ok(())
}

/// Checks if seccomp filter mode is supported by the kernel (without modifying current thread).
pub fn is_seccomp_supported() -> bool {
    let rc = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    rc >= 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seccomp_supported_query() {
        assert!(is_seccomp_supported());
    }
}
