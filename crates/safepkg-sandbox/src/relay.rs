use anyhow::{Context, Result};
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use tokio::net::{TcpListener, UnixStream};

/// Binds a local loopback TCP listener inside the sandboxed netns and forks a background relay
/// worker forwarding every TCP stream to the host-mounted Unix domain socket.
///
/// Returns the bound `127.0.0.1` port in the parent process.
pub fn spawn_loopback_to_uds_relay(uds_path: &Path) -> Result<u16> {
    let std_listener = StdTcpListener::bind("127.0.0.1:0")
        .context("Failed to bind loopback relay inside sandbox netns")?;
    std_listener
        .set_nonblocking(true)
        .context("Failed setting relay listener nonblocking")?;
    let port = std_listener
        .local_addr()
        .context("Failed reading relay local_addr")?
        .port();

    let uds_owned: PathBuf = uds_path.to_path_buf();

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error()).context("fork() for UDS relay failed");
    }

    if pid == 0 {
        // Child relay worker: die automatically when parent exits
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
        }
        if unsafe { libc::getppid() } == 1 {
            std::process::exit(0);
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Build relay tokio runtime");

        rt.block_on(async move {
            let listener = TcpListener::from_std(std_listener).expect("Convert TcpListener");
            while let Ok((mut tcp_stream, _)) = listener.accept().await {
                let target_uds = uds_owned.clone();
                tokio::spawn(async move {
                    if let Ok(mut unix_stream) = UnixStream::connect(&target_uds).await {
                        let _ =
                            tokio::io::copy_bidirectional(&mut tcp_stream, &mut unix_stream).await;
                    }
                });
            }
        });
        std::process::exit(0);
    }

    // Parent closes its handle to the listening socket and proceeds to execve
    drop(std_listener);
    Ok(port)
}
