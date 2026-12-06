# Architecture & Threat Model: SafePkg Dynamic Package Sandbox

## 1. Executive Summary

`safepkg` secures developer workstations and CI/CD pipelines by executing package managers inside a deterministic, unprivileged Linux containment boundary. Rather than relying solely on static CVE databases, `safepkg` enforces **two-phase lifecycle separation** (network-isolated fetching followed by air-gapped script execution), **in-kernel filesystem and syscall confinement** (`bubblewrap` namespaces + Landlock LSM + `seccomp-bpf`), **allowlist-first secret sanitization**, and **post-run workspace integrity auditing**.

## 2. Threat Model & Containment Layers

| Threat Vector | Containment Mechanism |
| :--- | :--- |
| Malicious `postinstall` / `setup.py` / `build.rs` exfiltrating secrets | Two-phase split executes build/lifecycle hooks inside `--unshare-net` air-gap after dependencies are fetched. |
| Proxy bypass via raw TCP/UDP sockets, `--noproxy '*'`, or DNS tunneling | Phase 1 retains `--unshare-net` and bridges HTTP/HTTPS strictly over a bind-mounted Unix domain socket (`/run/safepkg/proxy.sock`). |
| SSRF / DNS rebinding to `127.0.0.1`, RFC1918, or `169.254.169.254` | `safepkg-proxy` resolves DNS host-side, validates all IPs against forbidden ranges, and connects to the validated `SocketAddr`. |
| Credential & SSH/cloud key theft (`~/.ssh`, `~/.aws`, `./.env`, `~/.cargo/credentials.toml`) | Allowlist-first `EnvSanitizer` + `tmpfs`/`/dev/null` masks applied **after** project/cache binds so project secrets cannot be unmasked. |
| Container/namespace escape or kernel attack surface probing | `safepkg --internal-init` enforces `PR_SET_NO_NEW_PRIVS`, `RLIMIT_CORE=0`, Landlock LSM path/port rules, and a `seccomp-bpf` denylist (`ptrace`, `unshare`, `setns`, `mount`, `bpf`, `keyctl`, etc.). |
| Post-install tampering with source files or git hooks | `safepkg-audit` snapshots the repository before and after execution, failing builds on protected path writes and emitting JSON / SARIF 2.1.0 reports. |

## 3. Why Unprivileged Namespaces + Landlock + Seccomp Replaced Kernel eBPF

Early exploratory drafts considered kernel eBPF probes (`aya`) for syscall monitoring. In practice:
1. Unprivileged eBPF is disabled on modern Linux distributions (`kernel.unprivileged_bpf_disabled = 1`).
2. `bubblewrap` user/mount/PID/network namespaces combined with in-sandbox **Landlock LSM** and **seccomp-bpf** provide **100% unprivileged, kernel-enforced prevention** (not just post-hoc detection) with zero `CAP_BPF` or root requirements.
3. For restricted container environments where unprivileged user namespaces are disabled (e.g., Ubuntu 24.04 AppArmor or unprivileged Docker), `--fallback-lsm` preserves Landlock + seccomp + env sanitization guarantees.
