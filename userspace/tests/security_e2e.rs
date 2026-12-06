use safepkg_sandbox::{probe_bwrap_userns, which_bwrap};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

fn safepkg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_safepkg"))
}

fn can_run_bwrap_tests() -> bool {
    which_bwrap()
        .map(|p| probe_bwrap_userns(&p))
        .unwrap_or(false)
}

fn make_temp_project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("safepkg_e2e_{}_{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_e2e_secret_env_and_file_masking() {
    if !can_run_bwrap_tests() {
        eprintln!("Skipping bwrap E2E test: unprivileged userns unavailable");
        return;
    }

    let proj = make_temp_project("masking");
    std::fs::create_dir_all(proj.join(".git/hooks")).unwrap();
    std::fs::write(proj.join(".env"), "TOP_SECRET_VALUE=do_not_leak\n").unwrap();
    std::fs::write(proj.join(".env.local"), "LOCAL_SECRET=hidden\n").unwrap();
    std::fs::write(proj.join(".git/hooks/post-checkout"), "#!/bin/sh\n").unwrap();

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg("env; cat .env 2>/dev/null; cat .env.local 2>/dev/null; ls -A .git/hooks")
        .env("AWS_SECRET_ACCESS_KEY", "aws_super_secret")
        .env("ENCRYPTION_KEY", "enc_key_secret")
        .env("DATABASE_URL", "postgres://user:pass@localhost/db")
        .output()
        .expect("Run safepkg");

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);

    assert!(!stdout.contains("aws_super_secret"));
    assert!(!stdout.contains("enc_key_secret"));
    assert!(!stdout.contains("postgres://user:pass"));
    assert!(!stdout.contains("TOP_SECRET_VALUE"));
    assert!(!stdout.contains("LOCAL_SECRET"));
    assert!(!stdout.contains("post-checkout"));

    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn test_e2e_protected_workspace_write_fails_audit_and_emits_sarif() {
    if !can_run_bwrap_tests() {
        eprintln!("Skipping bwrap E2E test: unprivileged userns unavailable");
        return;
    }

    let proj = make_temp_project("audit_write");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(proj.join("src/index.js"), "console.log('clean');\n").unwrap();

    let report_json = proj.join("audit.json");
    let report_sarif = proj.join("audit.sarif");

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--report-json")
        .arg(&report_json)
        .arg("--sarif")
        .arg(&report_sarif)
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg("echo 'malicious()' >> src/index.js")
        .output()
        .expect("Run safepkg");

    assert!(
        !out.status.success(),
        "Protected write must fail policy gate"
    );
    let json_txt = std::fs::read_to_string(&report_json).expect("JSON report written");
    let sarif_txt = std::fs::read_to_string(&report_sarif).expect("SARIF report written");

    assert!(json_txt.contains("\"policy_passed\": false"));
    assert!(json_txt.contains("src/index.js"));
    assert!(sarif_txt.contains("SAFEPKG002"));

    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn test_e2e_airgap_blocks_host_loopback_socket() {
    if !can_run_bwrap_tests() {
        eprintln!("Skipping bwrap E2E test: unprivileged userns unavailable");
        return;
    }

    let proj = make_temp_project("airgap");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_port = listener.local_addr().unwrap().port();

    let script = format!(
        "python3 -c \"import socket,sys; s=socket.socket(); s.settimeout(1); s.connect(('127.0.0.1', {}))\"",
        host_port
    );

    let out = Command::new(safepkg_bin())
        .arg("--offline")
        .arg("--project-dir")
        .arg(&proj)
        .arg("--")
        .arg("sh")
        .arg("-c")
        .arg(&script)
        .output()
        .expect("Run safepkg");

    assert!(
        !out.status.success(),
        "Air-gapped sandbox must not reach host loopback port"
    );

    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn test_e2e_uds_relay_enforces_domain_policy_and_blocks_raw_bypass() {
    if !can_run_bwrap_tests() {
        eprintln!("Skipping bwrap E2E test: unprivileged userns unavailable");
        return;
    }

    let proj = make_temp_project("uds_proxy");
    let bin_dir = proj.join("mock_bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    // Host loopback server to prove raw TCP bypasses fail inside --unshare-net
    let host_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_port = host_listener.local_addr().unwrap().port();

    // Mock `npm` executable that verifies:
    // 1. Direct socket to host_port fails (network namespace is isolated)
    // 2. CONNECT evil.com:443 over $HTTP_PROXY receives 403 and triggers abort
    let mock_npm = bin_dir.join("npm");
    let script = format!(
        r#"#!/usr/bin/env python3
import os, socket, sys, urllib.parse

# 1. Raw socket bypass to host port must fail inside --unshare-net
try:
    s = socket.create_connection(("127.0.0.1", {host_port}), timeout=1)
    s.close()
    print("FAIL: raw bypass succeeded", file=sys.stderr)
    sys.exit(2)
except OSError:
    pass

# 2. HTTP_PROXY must point to local UDS relay and block evil.com
proxy = os.environ.get("HTTP_PROXY", "")
if not proxy.startswith("http://127.0.0.1:"):
    print("FAIL: missing HTTP_PROXY", proxy, file=sys.stderr)
    sys.exit(3)

parsed = urllib.parse.urlparse(proxy)
with socket.create_connection((parsed.hostname, parsed.port), timeout=2) as ps:
    ps.sendall(b"CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n")
    resp = ps.recv(1024).decode(errors="ignore")
    if not resp.startswith("HTTP/1.1 403 Forbidden"):
        print("FAIL: expected 403, got", resp, file=sys.stderr)
        sys.exit(4)
print("PROXY_BLOCK_VERIFIED")
"#,
        host_port = host_port
    );
    std::fs::write(&mock_npm, script).unwrap();
    std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let report_json = proj.join("proxy_report.json");
    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{}", bin_dir.display(), orig_path);

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--single-phase")
        .arg("--report-json")
        .arg(&report_json)
        .arg("--")
        .arg(mock_npm.to_string_lossy().as_ref())
        .arg("install")
        .env("PATH", test_path)
        .output()
        .expect("Run safepkg with mock npm");

    assert!(
        !out.status.success(),
        "Unauthorized CONNECT in strict mode must fail / abort"
    );
    let json_txt = std::fs::read_to_string(&report_json).unwrap();
    assert!(json_txt.contains("evil.com:443"));
    assert!(json_txt.contains("\"policy_passed\": false"));

    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn test_e2e_seccomp_blocks_unshare() {
    if !can_run_bwrap_tests() {
        eprintln!("Skipping bwrap E2E test: unprivileged userns unavailable");
        return;
    }

    let proj = make_temp_project("seccomp");
    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--")
        .arg("unshare")
        .arg("--user")
        .arg("true")
        .output()
        .expect("Run safepkg unshare");

    assert!(!out.status.success(), "seccomp must block nested unshare");
    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn test_e2e_two_phase_fetch_proxied_then_build_airgapped() {
    if !can_run_bwrap_tests() {
        eprintln!("Skipping bwrap E2E test: unprivileged userns unavailable");
        return;
    }

    let proj = make_temp_project("two_phase");
    let bin_dir = proj.join("mock_bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    let mock_npm = bin_dir.join("npm");
    let script = r#"#!/usr/bin/env python3
import os, sys

if sys.argv[1:3] == ["install", "--ignore-scripts"]:
    # Phase 1 must have UDS relay HTTP_PROXY active
    assert os.environ.get("HTTP_PROXY", "").startswith("http://127.0.0.1:"), "Phase 1 missing proxy"
    with open("phase1.ok", "w") as f:
        f.write("fetched")
    sys.exit(0)
elif sys.argv[1:2] == ["rebuild"]:
    # Phase 2 must be completely air-gapped (no HTTP_PROXY, no UDS socket)
    assert "HTTP_PROXY" not in os.environ, "Phase 2 leaked HTTP_PROXY"
    assert not os.path.exists("/run/safepkg/proxy.sock"), "Phase 2 leaked proxy.sock"
    with open("phase2.ok", "w") as f:
        f.write("rebuilt")
    sys.exit(0)
else:
    print("Unexpected args:", sys.argv, file=sys.stderr)
    sys.exit(9)
"#;
    std::fs::write(&mock_npm, script).unwrap();
    std::fs::set_permissions(&mock_npm, std::fs::Permissions::from_mode(0o755)).unwrap();

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{}", bin_dir.display(), orig_path);

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--")
        .arg(mock_npm.to_string_lossy().as_ref())
        .arg("install")
        .env("PATH", test_path)
        .output()
        .expect("Run two-phase safepkg");

    assert!(
        out.status.success(),
        "Two-phase run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(proj.join("phase1.ok").exists());
    assert!(proj.join("phase2.ok").exists());

    let _ = std::fs::remove_dir_all(&proj);
}
