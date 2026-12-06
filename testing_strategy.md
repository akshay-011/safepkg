# Testing Strategy: SafePkg

SafePkg verifies its containment guarantees through layered unit tests, proxy protocol/SSRF tests, and real Linux sandbox integration tests (`userspace/tests/security_e2e.rs`).

## 1. Unit & Component Tests
- **`safepkg-core`**: Schema v2 TOML parsing (`deny_unknown_fields`), hierarchical config layering, allowlist-first environment sanitization, multi-flag CLI subcommand detection, and two-phase `ExecutionPlan` compilation.
- **`safepkg-proxy`**: Authority & IPv6 parsing, `Host`/URI smuggling rejection, IPv4/IPv6 SSRF range rejection, Unix domain socket filtering, and `fail_fast` abort channel triggers.
- **`safepkg-sandbox`**: Mount precedence invariants (masked paths always mounted after `project_dir` bind), `--unshare-net` UDS preservation, Landlock ABI detection, and seccomp availability.
- **`safepkg-audit` & `safepkg-shim`**: Pre/post workspace diff detection, SARIF 2.1.0 generation, and PATH shim resolution.

## 2. End-to-End Security & Supply-Chain Attack Tests
- **`userspace/tests/security_e2e.rs`**:
  - **Secret Env & File Masking**: Verifies `AWS_SECRET_ACCESS_KEY`, `ENCRYPTION_KEY`, `DATABASE_URL`, `./.env`, `./.env.*`, and `./.git/hooks/*` are invisible inside the sandbox.
  - **Protected Workspace Write Gate**: Verifies writes to `src/` trigger a policy failure and `SAFEPKG002` SARIF result.
  - **Air-Gap Network Isolation**: Verifies outbound TCP to host loopback fails under `--offline` (`--unshare-net`).
  - **UDS Proxy Bypass Resistance**: Verifies raw sockets ignoring `HTTP_PROXY` fail (`ENETUNREACH`), while unauthorized `CONNECT` requests return `403` and trigger fail-fast termination.
  - **Seccomp Syscall Confinement**: Verifies `unshare --user` is blocked inside the sandbox.
  - **Two-Phase Lifecycle Separation**: Verifies Phase 1 receives the UDS proxy while Phase 2 runs with `HTTP_PROXY` unset and `/run/safepkg/proxy.sock` absent.
- **`userspace/tests/supply_chain_attack.rs`** (with fixtures in `userspace/tests/fixtures/`):
  - **Malicious `npm` `postinstall` Attack (`evil-npm-pkg`)**: Packs a real `.tgz` dependency with a `postinstall` worm attempting env credential harvesting, `.env`/`.git/hooks` reading, TCP exfiltration, `unshare` escape, and `src/` + `.git/hooks` tampering.
  - **Malicious Cargo `build.rs` Attack (`evil-cargo-crate`)**: Runs `safepkg cargo build` on a crate whose `build.rs` attempts credential harvesting, file theft, TCP exfiltration, and `src/lib.rs` tampering during Phase 2.

## 3. Running Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
