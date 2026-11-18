# SafePkg

A high-performance, deterministic, and 100% unprivileged dynamic sandbox for secure package installation (`npm`, `yarn`, `pnpm`, `pip`, `cargo`).

## 🛡️ Overview

`safepkg` protects developer workstations and CI/CD runners from software supply-chain attacks (token harvesting, malicious `postinstall` hooks, obfuscated scripts, and reverse shells) by executing package managers inside a tightly constrained, dynamic sandbox.

Unlike passive threat-intel scanners that rely on known CVE databases, `safepkg` enforces **in-kernel isolation, zero-trust network egress controls, and environment sanitization** in real time.

```
+---------------------------------------------------------------------------------------+
|                                    safepkg CLI                                        |
|  1. Parse CLI & Resolve Target Manager (npm / yarn / pnpm / pip)                      |
|  2. Load Hierarchy Config (~/.config/safepkg/config.toml + ./.safepkg.toml)           |
|  3. Sanitize Ambient Environment (Strip AWS, SSH, NPM tokens, secrets)                |
+---------------------------------------------------------------------------------------+
                                           |
                                           v
+---------------------------------------------------------------------------------------+
|                            Phase 1: Package Fetching Phase                            |
|  - Namespace: Network Namespace + Mount Namespace (Bubblewrap)                        |
|  - Network: Isolated through local SOCKS5 / transparent filtering proxy               |
|  - Access: Allowed domains ONLY (registry.npmjs.org, pypi.org, github.com)            |
|  - Filesystem: Read-only host, isolated cache directory, strict secret masking        |
+---------------------------------------------------------------------------------------+
                                           |
                                           v
+---------------------------------------------------------------------------------------+
|                    Phase 2: Build & Execution Phase (postinstall / setup.py)           |
|  - Network: COMPLETE AIR-GAP (Network unshared, loopback only, zero outbound access) |
|  - Sandbox: Bubblewrap + Landlock LSM (Unprivileged Linux)                            |
|  - Filesystem: Read-write scoped strictly to `./node_modules` / build dir             |
|  - Masked: ~/.ssh, ~/.aws, ~/.gnupg, ~/.config, ~/.env -> mapped to empty tmpfs       |
+---------------------------------------------------------------------------------------+
```

## ✨ Core Pillars

- **100% Unprivileged Sandbox**: Operates via unprivileged Linux user namespaces (`bubblewrap`). Does not require `sudo` or host root privileges.
- **Domain-Filtering Network Proxy**: Restricts outbound HTTP/HTTPS connections strictly to authorized registries (`registry.npmjs.org`, `pypi.org`, `github.com`). Unauthorized domains and direct IP exfiltration attempts are blocked with HTTP 403.
- **Multi-Phase Air-Gap Protection**: During installation script execution (`postinstall`, `setup.py`), outbound networking can be severed completely so native builds (`node-gyp`, `gcc`) compile offline without exfiltration avenues.
- **Automated Secret Sanitization**: Automatically strips ambient tokens (`AWS_SECRET_ACCESS_KEY`, `NPM_TOKEN`, `GITHUB_TOKEN`, `SSH_AUTH_SOCK`, `*KEY*`, `*TOKEN*`) from child process environments.
- **Filesystem Secret Masking**: Mounts empty `tmpfs` overlays over sensitive directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `/etc/shadow`), rendering them invisible to malicious scripts.

## 🚀 Installation & System Requirements

Requires Linux with unprivileged user namespaces and `bubblewrap` installed (`pacman -S bubblewrap` or `apt install bubblewrap`).

```bash
cargo build --release
sudo cp target/release/safepkg /usr/local/bin/
```

## 📖 Usage

### Basic Usage
Wrap any package manager invocation with `safepkg`:

```bash
# Sandboxed npm install with registry filtering
safepkg npm install

# Sandboxed pip install
safepkg pip install -r requirements.txt

# Air-gapped offline execution
safepkg --offline cargo build
```

### Diagnostics & Inspection

```bash
# Verify system namespace support, bubblewrap, and LSM availability
safepkg verify

# Audit environment variables to preview which secrets are stripped
safepkg check-env

# Generate a project configuration template
safepkg init-config

# Dry-run inspection of bubblewrap arguments
safepkg --dry-run npm install
```

## 🛠️ Configuration (`.safepkg.toml`)

SafePkg loads configuration hierarchically:
1. Local project file: `./.safepkg.toml` or `./safepkg.toml`
2. User global config: `~/.config/safepkg/config.toml`
3. Built-in `strict` defaults

```toml
profile = "strict"

[network]
# Set to false to sever outbound network during build/install script execution
allow_during_build = false

# Permitted registries and domains for dependency downloads
allowed_domains = [
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "github.com",
    "api.github.com"
]

[filesystem]
# Sensitive locations masked with empty tmpfs inside sandbox
masked_paths = [
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.netrc",
    "~/.config/gh",
    "~/.docker",
    "/etc/shadow",
    "/root"
]

# Additional mounts if needed
extra_ro_paths = []
extra_rw_paths = []

[env]
# Automatically strip ambient API keys, tokens, and passwords
strip_secrets = true
extra_blocked = []
extra_allowed = []
```

## 🧪 Testing & Verification

Run the automated test suite across all workspace crates:

```bash
cargo test --workspace
```

The test suite validates:
- **`safepkg-core`**: Strict TOML parsing, path resolution, manager classification, and environment secret sanitization.
- **`safepkg-proxy`**: HTTP/HTTPS CONNECT tunnel filtering, subdomain wildcard matching, and connection termination upon violation.
- **`safepkg-sandbox`**: Bubblewrap argument compilation, network namespace toggles, and sensitive path masking.

## 📜 License

MIT
