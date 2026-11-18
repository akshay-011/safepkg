use anyhow::{Context, Result};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
pub struct DomainFilter {
    allowed_domains: HashSet<String>,
}

impl DomainFilter {
    pub fn new(domains: Vec<String>) -> Self {
        let mut allowed = HashSet::new();
        for d in domains {
            allowed.insert(d.trim().to_ascii_lowercase());
        }
        Self {
            allowed_domains: allowed,
        }
    }

    /// Checks if a given host (with or without port) is permitted.
    pub fn is_allowed(&self, host_port: &str) -> bool {
        let host = host_port
            .split(':')
            .next()
            .unwrap_or(host_port)
            .trim()
            .to_ascii_lowercase();

        if host.is_empty() {
            return false;
        }

        // Exact match
        if self.allowed_domains.contains(&host) {
            return true;
        }

        // Subdomain matching: e.g. api.github.com matches github.com or *.github.com
        for allowed in &self.allowed_domains {
            if allowed.starts_with("*.") {
                let suffix = &allowed[1..]; // ".github.com"
                if host.ends_with(suffix) {
                    return true;
                }
            } else {
                let suffix = format!(".{}", allowed);
                if host.ends_with(&suffix) {
                    return true;
                }
            }
        }

        false
    }
}

pub struct ProxyHandle {
    pub port: u16,
    shutdown: Arc<AtomicBool>,
    violations: Arc<Mutex<Vec<String>>>,
}

impl ProxyHandle {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    pub async fn get_violations(&self) -> Vec<String> {
        let guard = self.violations.lock().await;
        guard.clone()
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawns a domain-filtering HTTP/HTTPS CONNECT proxy on 127.0.0.1.
pub async fn start_proxy(allowed_domains: Vec<String>) -> Result<ProxyHandle> {
    let filter = Arc::new(DomainFilter::new(allowed_domains));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("Failed to bind proxy on 127.0.0.1")?;
    let port = listener
        .local_addr()
        .context("Failed to read bound proxy local address")?
        .port();

    let shutdown = Arc::new(AtomicBool::new(false));
    let violations = Arc::new(Mutex::new(Vec::new()));

    let shutdown_loop = Arc::clone(&shutdown);
    let violations_loop = Arc::clone(&violations);
    let filter_loop = Arc::clone(&filter);

    tokio::spawn(async move {
        loop {
            if shutdown_loop.load(Ordering::SeqCst) {
                break;
            }

            // Accept connection with timeout check
            tokio::select! {
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((client_stream, _addr)) => {
                            let filter = Arc::clone(&filter_loop);
                            let violations = Arc::clone(&violations_loop);
                            tokio::spawn(async move {
                                if let Err(e) = handle_client(client_stream, filter, violations).await {
                                    // Connection errors are normal on aborts/closes
                                    let _ = e;
                                }
                            });
                        }
                        Err(_) => break,
                    }
                }
                _ = tokio::time::sleep(tokio::time::Duration::from_millis(100)) => {
                    if shutdown_loop.load(Ordering::SeqCst) {
                        break;
                    }
                }
            }
        }
    });

    Ok(ProxyHandle {
        port,
        shutdown,
        violations,
    })
}

async fn handle_client(
    mut client: TcpStream,
    filter: Arc<DomainFilter>,
    violations: Arc<Mutex<Vec<String>>>,
) -> Result<()> {
    let mut buf = [0u8; 4096];
    let n = client
        .read(&mut buf)
        .await
        .context("Failed to read initial request from client")?;
    if n == 0 {
        return Ok(());
    }

    let request_str = String::from_utf8_lossy(&buf[..n]);
    let first_line = request_str.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();

    if parts.len() < 2 {
        return Ok(());
    }

    let method = parts[0];
    let target = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        // HTTPS tunnel request: target is "hostname:port"
        let host_port = target;
        if !filter.is_allowed(host_port) {
            let mut guard = violations.lock().await;
            guard.push(format!("CONNECT {}", host_port));
            drop(guard);

            let response = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSafePkg: Destination blocked by policy.\r\n";
            let _ = client.write_all(response).await;
            return Ok(());
        }

        let target_stream = match TcpStream::connect(host_port).await {
            Ok(stream) => stream,
            Err(_) => {
                let err_resp = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
                let _ = client.write_all(err_resp).await;
                return Ok(());
            }
        };

        // Inform client tunnel is ready
        let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        client
            .write_all(established)
            .await
            .context("Failed writing 200 Established")?;

        let (mut cr, mut cw) = client.into_split();
        let (mut tr, mut tw) = target_stream.into_split();

        let client_to_target = tokio::io::copy(&mut cr, &mut tw);
        let target_to_client = tokio::io::copy(&mut tr, &mut cw);

        tokio::select! {
            _ = client_to_target => {},
            _ = target_to_client => {},
        }
    } else {
        // Plain HTTP: Extract host from Host header or URL
        let mut host = "";
        for line in request_str.lines() {
            if line.to_ascii_lowercase().starts_with("host:") {
                host = line[5..].trim();
                break;
            }
        }

        if host.is_empty() {
            if let Some(stripped) = target.strip_prefix("http://") {
                host = stripped.split('/').next().unwrap_or("");
            }
        }

        if !filter.is_allowed(host) {
            let mut guard = violations.lock().await;
            guard.push(format!("HTTP {} {}", method, host));
            drop(guard);

            let response = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSafePkg: Destination blocked by policy.\r\n";
            let _ = client.write_all(response).await;
            return Ok(());
        }

        let target_host_port = if host.contains(':') {
            host.to_string()
        } else {
            format!("{}:80", host)
        };

        let mut target_stream = match TcpStream::connect(&target_host_port).await {
            Ok(s) => s,
            Err(_) => {
                let err_resp = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
                let _ = client.write_all(err_resp).await;
                return Ok(());
            }
        };

        target_stream
            .write_all(&buf[..n])
            .await
            .context("Failed forwarding HTTP request")?;

        let (mut cr, mut cw) = client.into_split();
        let (mut tr, mut tw) = target_stream.into_split();

        let client_to_target = tokio::io::copy(&mut cr, &mut tw);
        let target_to_client = tokio::io::copy(&mut tr, &mut cw);

        tokio::select! {
            _ = client_to_target => {},
            _ = target_to_client => {},
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn test_domain_filter_exact_match() {
        let filter = DomainFilter::new(vec![
            "registry.npmjs.org".to_string(),
            "pypi.org".to_string(),
        ]);

        assert!(filter.is_allowed("registry.npmjs.org"));
        assert!(filter.is_allowed("registry.npmjs.org:443"));
        assert!(filter.is_allowed("pypi.org"));
        assert!(filter.is_allowed("pypi.org:80"));

        assert!(!filter.is_allowed("evil.com"));
        assert!(!filter.is_allowed("attacker.net:443"));
    }

    #[test]
    fn test_domain_filter_subdomain_match() {
        let filter = DomainFilter::new(vec!["github.com".to_string(), "*.npmjs.org".to_string()]);

        assert!(filter.is_allowed("github.com"));
        assert!(filter.is_allowed("api.github.com"));
        assert!(filter.is_allowed("codeload.github.com:443"));
        assert!(filter.is_allowed("registry.npmjs.org"));
        assert!(!filter.is_allowed("fakegithub.com"));
    }

    #[tokio::test]
    async fn test_proxy_blocks_unauthorized_connect() {
        let proxy = start_proxy(vec!["registry.npmjs.org".to_string()])
            .await
            .expect("Failed to start proxy");

        let addr: SocketAddr = format!("127.0.0.1:{}", proxy.port()).parse().unwrap();
        let mut client = TcpStream::connect(addr).await.expect("Connect to proxy");

        let req = b"CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n";
        client.write_all(req).await.expect("Write connect");

        let mut buf = [0u8; 1024];
        let n = client.read(&mut buf).await.expect("Read response");
        let resp = String::from_utf8_lossy(&buf[..n]);

        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        let violations = proxy.get_violations().await;
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0], "CONNECT evil.com:443");
    }
}
