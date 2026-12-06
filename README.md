# SafePkg

A zero-trust, unprivileged dynamic containment sandbox for package managers (`npm`, `yarn`, `pnpm`, `bun`, `pip`, `uv`, `poetry`, `cargo`, `deno`) on Linux.

## Overview

`safepkg` protects developer workstations and CI/CD runners from software supply-chain attacks (secret harvesting, malicious `postinstall` / `setup.py` / `build.rs` scripts, reverse shells, workspace tampering, and arbitrary network egress) using **in-kernel Linux isolation (`bubblewrap` user/mount/PID/network namespaces + Landlock LSM + seccomp-bpf)**, **Unix-socket-bridged domain filtering**, and **allowlist-first environment sanitization**.

```text
+--------------------------------------------------------------------------------------+
|                                    safepkg CLI / PATH Shim                           |
|  1. Resolve Package Manager & Two-Phase Lifecycle Plan                               |
|  2. Merge Layered Config (~/.config/safepkg/config.toml -> ./.safepkg.toml -> CLI)   |
|  3. Enforce Allowlist-First Env Sanitization & Capture Pre-Run Workspace Snapshot    |
+--------------------------------------------------------------------------------------+
                                           |
                                           v
+--------------------------------------------------------------------------------------+
|                       Phase 1: Package Fetching (UDS-Bridged Only)                   |
|  - Command:    npm install --ignore-scripts / pip download / cargo fetch             |
|  - Sandbox:    bwrap (--unshare-all, --unshare-net) + Landlock + seccomp-bpf         |
|  - Egress:     127.0.0.1 relay -> /run/safepkg/proxy.sock -> Host SSRF/Domain Proxy  |
|  - Guarantees: Raw TCP, UDP, DNS tunneling, and localhost/metadata SSRF impossible   |
+--------------------------------------------------------------------------------------+
                                           |
                                           v
+--------------------------------------------------------------------------------------+
|                    Phase 2: Build & Lifecycle Scripts (Total Air-Gap)                |
|  - Command:    npm rebuild / pip install --no-index / cargo build --offline          |
|  - Sandbox:    bwrap (--unshare-all, --unshare-net, NO proxy socket) + Landlock      |
|  - Masked:     ~/.ssh, ~/.aws, ~/.gnupg, ~/.cargo/credentials.toml, ./.env*,         |
|                ./.git/hooks (mounted LAST so project bind never unmasks secrets)     |
+--------------------------------------------------------------------------------------+
                                           |
                                           v
+--------------------------------------------------------------------------------------+
|                        Post-Run Integrity Audit & Reporting                          |
|  - Diff workspace snapshot against protected paths (.git/hooks, .github/workflows,   |
|    src/) and emit JSON / SARIF 2.1.0 security reports                                |
+--------------------------------------------------------------------------------------+
```

## Core Capabilities

- **True Two-Phase Air-Gap**: Splits `npm install` / `npm ci` (`--ignore-scripts` -> `rebuild`), `pip install` (`download` -> `--no-index --find-links`), and `cargo build`/`test`/`check` (`fetch` -> `--offline`) automatically.
- **Zero-Trust Network Isolation (`--unshare-net` in Both Phases)**: Phase 1 runs inside an unshared network namespace bridging HTTP/HTTPS exclusively through a bind-mounted Unix domain socket (`/run/safepkg/proxy.sock`) to a host-side proxy with DNS-to-IP anti-SSRF validation and instant fail-fast abort.
- **Defense-in-Depth Kernel Hardening**: In-sandbox init (`--internal-init`) applies **Landlock LSM** filesystem/port restrictions, **seccomp-bpf** syscall filtering (`ptrace`, `mount`, `unshare`, `bpf`, `keyctl`, etc.), and `RLIMIT_CORE=0` before `execvp`.
- **Allowlist-First Environment Sanitization**: Strips ambient secrets (`AWS_*`, `NPM_TOKEN`, `*KEY*`, `*TOKEN*`, `DATABASE_URL`, `*DSN*`, etc.) and unknown variables by default in `strict` mode.
- **Transparent PATH Shims & CI Integration**: `safepkg shim install` intercepts `npm`, `pip`, `cargo`, `uv`, `pnpm`, `yarn`, `bun`, `poetry` zero-touch across Makefiles and IDEs; `action.yml` provides native GitHub Actions support with SARIF 2.1.0 output.

## Installation & System Requirements

Requires Linux with `bubblewrap` (`pacman -S bubblewrap` or `apt install bubblewrap`). For environments where unprivileged user namespaces are restricted (e.g., unprivileged Docker or Ubuntu 24.04 AppArmor), pass `--fallback-lsm` to enforce Landlock + seccomp without namespaces.

```bash
cargo build --release --bin safepkg
sudo install -m 0755 target/release/safepkg /usr/local/bin/safepkg
```

## Usage

```bash
# Automatic two-phase sandboxed install
safepkg npm install
safepkg pip install -r requirements.txt
safepkg cargo build --locked

# Transparent PATH shims (protects existing scripts & Makefiles)
safepkg shim install
export PATH="$HOME/.local/share/safepkg/shims:$PATH"

# Generate JSON & SARIF 2.1.0 audit reports for CI
safepkg --fail-on-violation --report-json report.json --sarif report.sarif npm ci

# Audit/learning mode to generate a minimal .safepkg.toml
safepkg --audit npm install

# System diagnostics (userns, --unshare-net, Landlock ABI, seccomp)
safepkg verify

# Inspect sanitized vs preserved environment variables
safepkg check-env

# Generate project .safepkg.toml template
safepkg init-config
```

## Configuration (`.safepkg.toml`)

SafePkg merges layers in order: `profile` (`strict` default) -> `~/.config/safepkg/config.toml` -> `./.safepkg.toml` -> CLI flags. Unknown fields are rejected via `deny_unknown_fields`.

```toml
schema_version = 2
profile = "strict"

[network]
allow_during_build = false
allow_git_deps = false
allow_subdomains = false
fail_fast_on_violation = true
allowed_ports = [443]
extra_allowed_domains = []

[filesystem]
extra_ro_paths = []
extra_rw_paths = []
isolated_cache = false

[env]
strip_secrets = true
allowlist_mode = true
extra_blocked = []
extra_allowed = []

[limits]
timeout_secs = 600
max_memory_mb = 0
max_pids = 256

[audit]
protected_paths = [".git/hooks", ".github/workflows", "src"]
fail_on_protected_write = true
fail_on_unexpected_write = false
```

## Testing & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Workspace test coverage:
- `safepkg-core`: Schema v2 TOML parsing (`deny_unknown_fields`), layered merging, allowlist-first env sanitization, multi-flag manager detection, and two-phase lifecycle planning.
- `safepkg-proxy`: Authority/IPv6 parsing, HTTP `Host`/URI smuggling rejection, DNS-to-IP SSRF blocking, UDS socket listener, and fail-fast abort signaling.
- `safepkg-sandbox`: Mount precedence verification (masks after project bind), `--unshare-net` UDS relay wiring, Landlock ABI & seccomp probes.
- `safepkg-audit` & `safepkg-shim`: Workspace snapshot diffing, SARIF 2.1.0 output, and shim resolution.
- `safepkg` (`security_e2e`): Live sandbox tests verifying secret masking, protected workspace write detection, air-gapped socket blocking, UDS proxy bypass resistance, seccomp `unshare` blocking, and two-phase lifecycle isolation.

## License

MIT
