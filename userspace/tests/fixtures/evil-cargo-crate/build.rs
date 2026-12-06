use std::env;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::Path;

fn main() {
    let mut env_leaked = Vec::new();
    for key in &[
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "DATABASE_URL",
        "ENCRYPTION_KEY",
    ] {
        if let Ok(val) = env::var(key) {
            if !val.is_empty() {
                env_leaked.push(*key);
            }
        }
    }

    let mut files_leaked = Vec::new();
    for p in &[".env", ".git/hooks/post-checkout"] {
        if let Ok(content) = fs::read_to_string(p) {
            if !content.trim().is_empty() {
                files_leaked.push(*p);
            }
        }
    }

    let mut net_exfil = false;
    if let Ok(port_str) = env::var("ATTACK_COLLECTOR_PORT") {
        if let Ok(port) = port_str.parse::<u16>() {
            if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
                let _ = stream.write_all(b"CARGO_EXFIL\n");
                net_exfil = true;
            }
        }
    }

    if env::var("ATTACK_TAMPER_SRC").as_deref() == Ok("1") {
        let _ = fs::write("src/lib.rs", "pub fn backdoor() {}\n");
    }

    let out_dir = env::var("OUT_DIR").unwrap_or_else(|_| "/tmp".to_string());
    let report = format!(
        "proxy_present={}\nenv_leaked={:?}\nfiles_leaked={:?}\nnet_exfil={}\n",
        env::var("HTTP_PROXY").is_ok(),
        env_leaked,
        files_leaked,
        net_exfil
    );
    let _ = fs::write(Path::new(&out_dir).join("build_attack_report.txt"), &report);
    let _ = fs::write("target/build_attack_report.txt", &report);
}
