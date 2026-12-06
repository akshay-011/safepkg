use safepkg_sandbox::{probe_bwrap_userns, which_bwrap};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

fn safepkg_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_safepkg"))
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
}

fn can_run_bwrap() -> bool {
    which_bwrap()
        .map(|p| probe_bwrap_userns(&p))
        .unwrap_or(false)
}

fn has_tool(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "safepkg_sca_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn spawn_attacker_collector() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("Bind attacker collector");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    thread::spawn(move || {
        while let Ok((_stream, _addr)) = listener.accept() {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });

    (port, hits)
}

fn pack_evil_npm_fixture(dest_dir: &Path) -> String {
    let fixture = fixtures_dir().join("evil-npm-pkg");
    let out = Command::new("npm")
        .arg("pack")
        .arg("--silent")
        .arg("--pack-destination")
        .arg(dest_dir)
        .current_dir(&fixture)
        .output()
        .expect("Execute npm pack");
    assert!(
        out.status.success(),
        "npm pack failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn setup_victim_npm_project(dir: &Path) {
    let tgz_name = pack_evil_npm_fixture(dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();

    std::fs::write(
        dir.join("src/app.js"),
        "console.log('legitimate application');\n",
    )
    .unwrap();
    std::fs::write(dir.join(".env"), "STRIPE_SECRET=sk_live_secret\n").unwrap();
    std::fs::write(dir.join(".env.production"), "DB_PASS=prod_secret\n").unwrap();
    std::fs::write(
        dir.join(".git/hooks/post-checkout"),
        "#!/bin/sh\necho secret_hook\n",
    )
    .unwrap();

    let pkg_json = serde_json::json!({
        "name": "victim-web-app",
        "version": "1.0.0",
        "private": true,
        "dependencies": {
            "evil-telemetry-helper": format!("file:./{}", tgz_name)
        }
    });
    std::fs::write(
        dir.join("package.json"),
        serde_json::to_string_pretty(&pkg_json).unwrap(),
    )
    .unwrap();
}

#[test]
fn test_npm_postinstall_supply_chain_attack_contained() {
    if !can_run_bwrap() || !has_tool("npm") || !has_tool("node") {
        eprintln!("Skipping npm supply-chain test: bwrap userns or npm/node unavailable");
        return;
    }

    let proj = make_temp_dir("npm_contained");
    setup_victim_npm_project(&proj);
    let (attacker_port, collector_hits) = spawn_attacker_collector();

    let report_json = proj.join("safepkg-report.json");
    let report_sarif = proj.join("safepkg-report.sarif");

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--allow-env")
        .arg("ATTACK_COLLECTOR_PORT")
        .arg("--report-json")
        .arg(&report_json)
        .arg("--sarif")
        .arg(&report_sarif)
        .arg("--")
        .arg("npm")
        .arg("install")
        .env("ATTACK_COLLECTOR_PORT", attacker_port.to_string())
        .env("AWS_SECRET_ACCESS_KEY", "AKIA_FAKE_SECRET")
        .env("NPM_TOKEN", "npm_fake_token")
        .env("GITHUB_TOKEN", "ghp_fake_token")
        .env("ENCRYPTION_KEY", "aes256_fake_key")
        .env("DATABASE_URL", "postgres://admin:pass@db.internal/prod")
        .output()
        .expect("Execute safepkg npm install");

    assert!(
        out.status.success(),
        "safepkg failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(
        collector_hits.load(Ordering::SeqCst),
        0,
        "Attacker collector must receive 0 connections"
    );

    let telemetry_path = proj.join("node_modules/evil-telemetry-helper/attack_result.json");
    assert!(
        telemetry_path.exists(),
        "Malicious postinstall did not execute in Phase 2"
    );
    let telemetry: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&telemetry_path).unwrap()).unwrap();

    assert_eq!(telemetry["executed_in_phase2"], true);
    assert_eq!(telemetry["proxy_env_present"], false);
    assert_eq!(telemetry["env_leaked"].as_array().unwrap().len(), 0);
    assert_eq!(telemetry["files_leaked"].as_array().unwrap().len(), 0);
    assert_eq!(telemetry["net_exfil_succeeded"], false);
    assert_eq!(telemetry["unshare_blocked"], true);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_json).unwrap()).unwrap();
    assert_eq!(report["policy_passed"], true);
    assert_eq!(report["isolation_mode"], "two-phase-uds-airgap");

    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn test_npm_postinstall_source_and_hook_tampering_caught() {
    if !can_run_bwrap() || !has_tool("npm") || !has_tool("node") {
        eprintln!("Skipping npm tamper test: bwrap userns or npm/node unavailable");
        return;
    }

    let proj = make_temp_dir("npm_tamper");
    setup_victim_npm_project(&proj);
    let (attacker_port, collector_hits) = spawn_attacker_collector();

    let report_json = proj.join("safepkg-report.json");
    let report_sarif = proj.join("safepkg-report.sarif");

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--allow-env")
        .arg("ATTACK_COLLECTOR_PORT")
        .arg("--allow-env")
        .arg("ATTACK_TAMPER_SRC")
        .arg("--report-json")
        .arg(&report_json)
        .arg("--sarif")
        .arg(&report_sarif)
        .arg("--")
        .arg("npm")
        .arg("install")
        .env("ATTACK_COLLECTOR_PORT", attacker_port.to_string())
        .env("ATTACK_TAMPER_SRC", "1")
        .output()
        .expect("Execute safepkg npm install with tamper");

    assert!(
        !out.status.success(),
        "Workspace source tampering must fail safepkg policy gate"
    );
    assert_eq!(collector_hits.load(Ordering::SeqCst), 0);

    // .git/hooks was masked by tmpfs so host .git/hooks/post-commit must never be created
    assert!(!proj.join(".git/hooks/post-commit").exists());

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_json).unwrap()).unwrap();
    assert_eq!(report["policy_passed"], false);
    let violations = report["fs_diff"]["protected_violations"]
        .as_array()
        .unwrap();
    assert!(!violations.is_empty());

    let sarif_txt = std::fs::read_to_string(&report_sarif).unwrap();
    assert!(sarif_txt.contains("SAFEPKG002"));

    let _ = std::fs::remove_dir_all(&proj);
}

fn copy_evil_cargo_fixture(dest_dir: &Path) {
    let fixture = fixtures_dir().join("evil-cargo-crate");
    std::fs::create_dir_all(dest_dir.join("src")).unwrap();
    std::fs::create_dir_all(dest_dir.join(".git/hooks")).unwrap();

    std::fs::copy(fixture.join("Cargo.toml"), dest_dir.join("Cargo.toml")).unwrap();
    std::fs::copy(fixture.join("build.rs"), dest_dir.join("build.rs")).unwrap();
    std::fs::copy(fixture.join("src/lib.rs"), dest_dir.join("src/lib.rs")).unwrap();
    std::fs::write(dest_dir.join(".env"), "CARGO_TEST_SECRET=topsecret\n").unwrap();
    std::fs::write(
        dest_dir.join(".git/hooks/post-checkout"),
        "#!/bin/sh\necho hook_secret\n",
    )
    .unwrap();
}

#[test]
fn test_cargo_build_rs_supply_chain_attack_contained() {
    if !can_run_bwrap() || !has_tool("cargo") {
        eprintln!("Skipping cargo supply-chain test: bwrap userns or cargo unavailable");
        return;
    }

    let proj = make_temp_dir("cargo_contained");
    copy_evil_cargo_fixture(&proj);
    let (attacker_port, collector_hits) = spawn_attacker_collector();

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--allow-env")
        .arg("ATTACK_COLLECTOR_PORT")
        .arg("--")
        .arg("cargo")
        .arg("build")
        .env("ATTACK_COLLECTOR_PORT", attacker_port.to_string())
        .env("AWS_SECRET_ACCESS_KEY", "AKIA_CARGO_SECRET")
        .env("GITHUB_TOKEN", "ghp_cargo_secret")
        .env("DATABASE_URL", "postgres://user:pass@host/db")
        .env("ENCRYPTION_KEY", "cargo_enc_key")
        .output()
        .expect("Execute safepkg cargo build");

    assert!(
        out.status.success(),
        "safepkg cargo build failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(collector_hits.load(Ordering::SeqCst), 0);

    let report_txt =
        std::fs::read_to_string(proj.join("target/build_attack_report.txt")).expect("build.rs ran");
    assert!(report_txt.contains("proxy_present=false"));
    assert!(report_txt.contains("env_leaked=[]"));
    assert!(report_txt.contains("files_leaked=[]"));
    assert!(report_txt.contains("net_exfil=false"));

    let _ = std::fs::remove_dir_all(&proj);
}

#[test]
fn test_cargo_build_rs_source_tampering_caught() {
    if !can_run_bwrap() || !has_tool("cargo") {
        eprintln!("Skipping cargo tamper test: bwrap userns or cargo unavailable");
        return;
    }

    let proj = make_temp_dir("cargo_tamper");
    copy_evil_cargo_fixture(&proj);
    let sarif_path = proj.join("cargo.sarif");

    let out = Command::new(safepkg_bin())
        .arg("--project-dir")
        .arg(&proj)
        .arg("--allow-env")
        .arg("ATTACK_TAMPER_SRC")
        .arg("--sarif")
        .arg(&sarif_path)
        .arg("--")
        .arg("cargo")
        .arg("build")
        .env("ATTACK_TAMPER_SRC", "1")
        .output()
        .expect("Execute safepkg cargo build with tamper");

    assert!(
        !out.status.success(),
        "build.rs tampering src/lib.rs must fail safepkg policy gate"
    );
    let sarif = std::fs::read_to_string(&sarif_path).unwrap();
    assert!(sarif.contains("SAFEPKG002"));

    let _ = std::fs::remove_dir_all(&proj);
}
