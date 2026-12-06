use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{watch, Mutex};
use tokio::time::{timeout, Duration};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyEvent {
    pub allowed: bool,
    pub method: String,
    pub target: String,
    pub resolved_ip: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct ProxyPolicy {
    pub allowed_domains: Vec<String>,
    pub allow_subdomains: bool,
    pub allowed_ports: Vec<u16>,
    pub fail_fast_on_violation: bool,
}

impl Default for ProxyPolicy {
    fn default() -> Self {
        Self {
            allowed_domains: Vec::new(),
            allow_subdomains: false,
            allowed_ports: vec![443],
            fail_fast_on_violation: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DomainFilter {
    allowed_domains: HashSet<String>,
    allow_subdomains: bool,
    allowed_ports: HashSet<u16>,
}

impl DomainFilter {
    pub fn new(domains: Vec<String>) -> Self {
        Self::with_options(domains, false, vec![443, 80])
    }

    pub fn with_options(
        domains: Vec<String>,
        allow_subdomains: bool,
        allowed_ports: Vec<u16>,
    ) -> Self {
        let mut allowed = HashSet::new();
        for d in domains {
            let clean = d.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                allowed.insert(clean);
            }
        }
        Self {
            allowed_domains: allowed,
            allow_subdomains,
            allowed_ports: allowed_ports.into_iter().collect(),
        }
    }

    pub fn from_policy(policy: &ProxyPolicy) -> Self {
        Self::with_options(
            policy.allowed_domains.clone(),
            policy.allow_subdomains,
            policy.allowed_ports.clone(),
        )
    }

    /// Parses `host`, `host:port`, `[ipv6]`, or `[ipv6]:port` safely, rejecting userinfo and paths.
    pub fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16)> {
        let trimmed = authority.trim();
        if trimmed.is_empty()
            || trimmed.contains('@')
            || trimmed.contains('/')
            || trimmed.contains('?')
            || trimmed.contains('#')
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("Malformed authority '{}'", authority);
        }

        if let Some(rest) = trimmed.strip_prefix('[') {
            let end_bracket = rest
                .find(']')
                .context("Unclosed IPv6 bracket in authority")?;
            let ip_part = &rest[..end_bracket];
            if ip_part.parse::<Ipv6Addr>().is_err() {
                bail!("Invalid IPv6 literal '{}'", ip_part);
            }
            let after = &rest[end_bracket + 1..];
            let port = if after.is_empty() {
                default_port
            } else if let Some(port_str) = after.strip_prefix(':') {
                port_str
                    .parse::<u16>()
                    .with_context(|| format!("Invalid port in '{}'", authority))?
            } else {
                bail!("Unexpected trailing characters in '{}'", authority);
            };
            return Ok((ip_part.to_ascii_lowercase(), port));
        }

        if let Some((host, port_str)) = trimmed.rsplit_once(':') {
            // Multiple colons without brackets cannot be a valid host:port
            if host.contains(':') {
                bail!("Unbracketed IPv6 or malformed host '{}'", authority);
            }
            let port = port_str
                .parse::<u16>()
                .with_context(|| format!("Invalid port in '{}'", authority))?;
            if host.is_empty() {
                bail!("Empty host in '{}'", authority);
            }
            Ok((host.to_ascii_lowercase(), port))
        } else {
            Ok((trimmed.to_ascii_lowercase(), default_port))
        }
    }

    pub fn is_host_allowed(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return false;
        }

        if self.allowed_domains.contains(&host) {
            return true;
        }

        for allowed in &self.allowed_domains {
            if let Some(suffix_domain) = allowed.strip_prefix("*.") {
                let dot_suffix = format!(".{}", suffix_domain);
                if host.ends_with(&dot_suffix) && host.len() > dot_suffix.len() {
                    return true;
                }
            } else if self.allow_subdomains {
                let dot_suffix = format!(".{}", allowed);
                if host.ends_with(&dot_suffix) {
                    return true;
                }
            }
        }

        false
    }

    pub fn check_authority(&self, authority: &str, default_port: u16) -> Result<(String, u16)> {
        let (host, port) = Self::parse_authority(authority, default_port)?;
        if !self.allowed_ports.contains(&port) {
            bail!("Port {} is not permitted by proxy policy", port);
        }
        if !self.is_host_allowed(&host) {
            bail!("Domain '{}' is not in allowed_domains", host);
        }
        Ok((host, port))
    }

    /// Backward-compatible helper used by existing callers/tests.
    pub fn is_allowed(&self, host_port: &str) -> bool {
        let Ok((host, port)) = Self::parse_authority(host_port, 443) else {
            return false;
        };
        self.allowed_ports.contains(&port) && self.is_host_allowed(&host)
    }
}

/// Returns true if an IP address belongs to loopback, private, link-local, metadata, or reserved ranges.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(mapped_v4);
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_this_net = octets[0] == 0; // 0.0.0.0/8
    let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19); // 198.18.0.0/15
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
        || is_cgnat
        || is_this_net
        || is_benchmark
}

pub struct ProxyHandle {
    pub port: Option<u16>,
    socket_path: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    abort_rx: watch::Receiver<bool>,
    events: Arc<Mutex<Vec<ProxyEvent>>>,
}

impl ProxyHandle {
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(0)
    }

    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    pub fn subscribe_abort(&self) -> watch::Receiver<bool> {
        self.abort_rx.clone()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn get_events(&self) -> Vec<ProxyEvent> {
        self.events.lock().await.clone()
    }

    pub async fn get_violations(&self) -> Vec<String> {
        let guard = self.events.lock().await;
        guard
            .iter()
            .filter(|e| !e.allowed)
            .map(|e| format!("{} {} ({})", e.method, e.target, e.reason))
            .collect()
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(ref sock) = self.socket_path {
            let _ = std::fs::remove_file(sock);
        }
    }
}

struct ProxyState {
    filter: DomainFilter,
    fail_fast: bool,
    events: Arc<Mutex<Vec<ProxyEvent>>>,
    abort_tx: watch::Sender<bool>,
}

impl ProxyState {
    async fn record_blocked(&self, method: &str, target: &str, reason: &str) {
        {
            let mut guard = self.events.lock().await;
            guard.push(ProxyEvent {
                allowed: false,
                method: method.to_string(),
                target: target.to_string(),
                resolved_ip: None,
                reason: reason.to_string(),
            });
        }
        if self.fail_fast {
            let _ = self.abort_tx.send(true);
        }
    }

    async fn record_allowed(&self, method: &str, target: &str, ip: SocketAddr) {
        let mut guard = self.events.lock().await;
        guard.push(ProxyEvent {
            allowed: true,
            method: method.to_string(),
            target: target.to_string(),
            resolved_ip: Some(ip.to_string()),
            reason: "Allowed by policy".to_string(),
        });
    }
}

/// Spawns a hardened domain-filtering HTTP/HTTPS proxy on `127.0.0.1:0`.
pub async fn start_proxy(allowed_domains: Vec<String>) -> Result<ProxyHandle> {
    start_proxy_with_policy(ProxyPolicy {
        allowed_domains,
        allow_subdomains: false,
        allowed_ports: vec![443, 80],
        fail_fast_on_violation: false,
    })
    .await
}

pub async fn start_proxy_with_policy(policy: ProxyPolicy) -> Result<ProxyHandle> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("Failed to bind proxy on 127.0.0.1")?;
    let port = listener
        .local_addr()
        .context("Failed to read bound proxy local address")?
        .port();

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (abort_tx, abort_rx) = watch::channel(false);
    let events = Arc::new(Mutex::new(Vec::new()));

    let state = Arc::new(ProxyState {
        filter: DomainFilter::from_policy(&policy),
        fail_fast: policy.fail_fast_on_violation,
        events: Arc::clone(&events),
        abort_tx,
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let st = Arc::clone(&state);
                            tokio::spawn(async move {
                                let _ = handle_client(stream, st).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(ProxyHandle {
        port: Some(port),
        socket_path: None,
        shutdown_tx,
        abort_rx,
        events,
    })
}

/// Spawns a domain-filtering HTTP/HTTPS proxy bound to a Unix domain socket for `--unshare-net` sandboxes.
pub async fn start_uds_proxy(socket_path: &Path, policy: ProxyPolicy) -> Result<ProxyHandle> {
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed creating socket parent dir {:?}", parent))?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("Failed to bind UDS proxy at {:?}", socket_path))?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (abort_tx, abort_rx) = watch::channel(false);
    let events = Arc::new(Mutex::new(Vec::new()));

    let state = Arc::new(ProxyState {
        filter: DomainFilter::from_policy(&policy),
        fail_fast: policy.fail_fast_on_violation,
        events: Arc::clone(&events),
        abort_tx,
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let st = Arc::clone(&state);
                            tokio::spawn(async move {
                                let _ = handle_client(stream, st).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(ProxyHandle {
        port: None,
        socket_path: Some(socket_path.to_path_buf()),
        shutdown_tx,
        abort_rx,
        events,
    })
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];

    loop {
        if let Some(pos) = find_header_end(&buf) {
            return Ok((buf, pos));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("HTTP header exceeds {} bytes limit", MAX_HEADER_BYTES);
        }

        let n = timeout(HEADER_READ_TIMEOUT, stream.read(&mut chunk))
            .await
            .context("Timed out reading HTTP proxy headers")?
            .context("Failed reading client proxy request")?;
        if n == 0 {
            bail!("Unexpected EOF before end of HTTP headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn resolve_safe_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let mut resolved = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("DNS lookup failed for {}:{}", host, port))?;

    let mut chosen: Option<SocketAddr> = None;
    for addr in &mut resolved {
        if is_forbidden_ip(addr.ip()) {
            bail!(
                "SSRF protection blocked resolved forbidden IP {} for '{}'",
                addr.ip(),
                host
            );
        }
        if chosen.is_none() {
            chosen = Some(addr);
        }
    }

    chosen.with_context(|| format!("No DNS records returned for {}:{}", host, port))
}

async fn handle_client<S>(mut client: S, state: Arc<ProxyState>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (buf, header_end) = match read_http_head(&mut client).await {
        Ok(res) => res,
        Err(_) => return Ok(()),
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();

    if parts.len() < 3 {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    let method = parts[0];
    let target = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = match state.filter.check_authority(target, 443) {
            Ok(hp) => hp,
            Err(err) => {
                let reason = err.to_string();
                state.record_blocked("CONNECT", target, &reason).await;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSafePkg: {}\r\n",
                    reason
                );
                let _ = client.write_all(resp.as_bytes()).await;
                return Ok(());
            }
        };

        let addr = match resolve_safe_addr(&host, port).await {
            Ok(a) => a,
            Err(err) => {
                let reason = err.to_string();
                state.record_blocked("CONNECT", target, &reason).await;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSafePkg: {}\r\n",
                    reason
                );
                let _ = client.write_all(resp.as_bytes()).await;
                return Ok(());
            }
        };

        let target_stream = match TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Ok(());
            }
        };

        state.record_allowed("CONNECT", target, addr).await;

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .context("Failed writing 200 Established")?;

        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut tr, mut tw) = target_stream.into_split();

        let trailing = &buf[header_end..];
        if !trailing.is_empty() {
            tw.write_all(trailing).await?;
        }

        tokio::select! {
            _ = tokio::io::copy(&mut cr, &mut tw) => {},
            _ = tokio::io::copy(&mut tr, &mut cw) => {},
        }
        return Ok(());
    }

    // Plain HTTP validation: check duplicate Host headers and Transfer-Encoding + Content-Length smuggling
    let mut host_headers: Vec<&str> = Vec::new();
    let mut has_cl = false;
    let mut has_te = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("host") {
                host_headers.push(v.trim());
            } else if key.eq_ignore_ascii_case("content-length") {
                has_cl = true;
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
            }
        }
    }

    if host_headers.len() > 1 || (has_cl && has_te) {
        state
            .record_blocked(method, target, "Ambiguous HTTP headers rejected")
            .await;
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    let uri_authority = target
        .strip_prefix("http://")
        .and_then(|s| s.split('/').next());

    let effective_authority = match (uri_authority, host_headers.first().copied()) {
        (Some(u_auth), Some(h_auth)) => {
            let parsed_u = DomainFilter::parse_authority(u_auth, 80);
            let parsed_h = DomainFilter::parse_authority(h_auth, 80);
            match (parsed_u, parsed_h) {
                (Ok(u), Ok(h)) if u == h => u_auth,
                _ => {
                    state
                        .record_blocked(method, target, "Host header / request URI mismatch")
                        .await;
                    let _ = client
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                        .await;
                    return Ok(());
                }
            }
        }
        (Some(u_auth), None) => u_auth,
        (None, Some(h_auth)) => h_auth,
        (None, None) => "",
    };

    let (host, port) = match state.filter.check_authority(effective_authority, 80) {
        Ok(hp) => hp,
        Err(err) => {
            let reason = err.to_string();
            state
                .record_blocked(method, effective_authority, &reason)
                .await;
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSafePkg: {}\r\n",
                reason
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    };

    let addr = match resolve_safe_addr(&host, port).await {
        Ok(a) => a,
        Err(err) => {
            let reason = err.to_string();
            state
                .record_blocked(method, effective_authority, &reason)
                .await;
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nSafePkg: {}\r\n",
                reason
            );
            let _ = client.write_all(resp.as_bytes()).await;
            return Ok(());
        }
    };

    let mut target_stream = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    state
        .record_allowed(method, effective_authority, addr)
        .await;
    target_stream
        .write_all(&buf)
        .await
        .context("Failed forwarding HTTP request")?;

    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut tr, mut tw) = target_stream.into_split();

    tokio::select! {
        _ = tokio::io::copy(&mut cr, &mut tw) => {},
        _ = tokio::io::copy(&mut tr, &mut cw) => {},
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[test]
    fn test_domain_filter_exact_and_strict_subdomain_matching() {
        let filter = DomainFilter::with_options(
            vec![
                "registry.npmjs.org".to_string(),
                "github.com".to_string(),
                "*.pythonhosted.org".to_string(),
            ],
            false,
            vec![443, 80],
        );

        assert!(filter.is_allowed("registry.npmjs.org"));
        assert!(filter.is_allowed("registry.npmjs.org:443"));
        assert!(filter.is_allowed("github.com:443"));
        assert!(!filter.is_allowed("api.github.com:443"));
        assert!(filter.is_allowed("files.pythonhosted.org:443"));
        assert!(!filter.is_allowed("pythonhosted.org:443"));
        assert!(!filter.is_allowed("evil.com"));
        assert!(!filter.is_allowed("registry.npmjs.org@evil.com:443"));
        assert!(!filter.is_allowed("registry.npmjs.org:8443"));
    }

    #[test]
    fn test_ipv6_and_ssrf_detection() {
        let (h, p) = DomainFilter::parse_authority("[::1]:443", 443).unwrap();
        assert_eq!(h, "::1");
        assert_eq!(p, 443);

        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("169.254.169.254".parse().unwrap()));
        assert!(is_forbidden_ip("10.0.1.5".parse().unwrap()));
        assert!(is_forbidden_ip("100.64.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("::1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_forbidden_ip("104.16.25.34".parse().unwrap()));
    }

    #[tokio::test]
    async fn test_proxy_blocks_unauthorized_connect_and_fires_abort() {
        let proxy = start_proxy_with_policy(ProxyPolicy {
            allowed_domains: vec!["registry.npmjs.org".to_string()],
            allow_subdomains: false,
            allowed_ports: vec![443],
            fail_fast_on_violation: true,
        })
        .await
        .expect("Failed to start proxy");

        let mut abort_rx = proxy.subscribe_abort();
        assert!(!*abort_rx.borrow());

        let addr: SocketAddr = format!("127.0.0.1:{}", proxy.port()).parse().unwrap();
        let mut client = TcpStream::connect(addr).await.expect("Connect to proxy");

        let req = b"CONNECT evil.com:443 HTTP/1.1\r\nHost: evil.com:443\r\n\r\n";
        client.write_all(req).await.expect("Write connect");

        let mut buf = [0u8; 1024];
        let n = client.read(&mut buf).await.expect("Read response");
        let resp = String::from_utf8_lossy(&buf[..n]);

        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));
        abort_rx.changed().await.unwrap();
        assert!(*abort_rx.borrow());

        let violations = proxy.get_violations().await;
        assert_eq!(violations.len(), 1);
    }

    #[tokio::test]
    async fn test_proxy_rejects_host_uri_smuggling() {
        let proxy = start_proxy(vec!["registry.npmjs.org".to_string()])
            .await
            .unwrap();
        let addr: SocketAddr = format!("127.0.0.1:{}", proxy.port()).parse().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();

        let req = b"GET http://evil.com/steal HTTP/1.1\r\nHost: registry.npmjs.org\r\n\r\n";
        client.write_all(req).await.unwrap();

        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request"));
    }

    #[tokio::test]
    async fn test_uds_proxy_blocks_unauthorized_domain() {
        let sock_path =
            std::env::temp_dir().join(format!("safepkg_uds_{}.sock", std::process::id()));
        let proxy = start_uds_proxy(
            &sock_path,
            ProxyPolicy {
                allowed_domains: vec!["pypi.org".to_string()],
                allow_subdomains: false,
                allowed_ports: vec![443],
                fail_fast_on_violation: false,
            },
        )
        .await
        .unwrap();

        let mut client = UnixStream::connect(&sock_path).await.unwrap();
        client
            .write_all(b"CONNECT evil.org:443 HTTP/1.1\r\nHost: evil.org:443\r\n\r\n")
            .await
            .unwrap();

        let mut buf = [0u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 403 Forbidden"));
        assert_eq!(proxy.get_violations().await.len(), 1);
    }
}
