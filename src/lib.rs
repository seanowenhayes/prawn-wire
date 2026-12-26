pub mod ca;
pub mod cdp;
pub mod cdp_server;
pub mod forward;
pub mod mitm;
pub mod proxy;

use std::{env, path::PathBuf};

use tokio::{
    net::TcpListener,
    sync::{broadcast, mpsc},
};

use crate::{ca::CertificateAuthority, proxy::Proxy};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Start the proxy and the DevTools server, configured from the environment.
///
/// Runs until the proxy stops, and returns an error if either port is taken.
pub async fn start() -> Result<(), BoxError> {
    let (proxy_tx, proxy_rx) = mpsc::channel(256);
    let (cdp_tx, _) = broadcast::channel(256);

    let mut proxy = Proxy::new(proxy_tx);
    if env::var("MITM_MODE").is_ok_and(|v| v.eq_ignore_ascii_case("true")) {
        let dir = data_dir()?;
        proxy = proxy.intercepting(CertificateAuthority::load_or_create(&dir)?);
        println!(
            "Decrypting HTTPS. Clients must trust {}",
            CertificateAuthority::cert_path(&dir).display()
        );
    }

    let proxy_listener = bind("PROXY_SERVER_PORT", 3003).await?;
    let cdp_listener = bind("CDP_SERVER_PORT", 9222).await?;
    println!("Proxy:    http://{}", proxy_listener.local_addr()?);
    println!(
        "DevTools: open chrome://inspect, click Configure and add {}",
        cdp_listener.local_addr()?
    );

    tokio::spawn(cdp::bridge(proxy_rx, cdp_tx.clone()));
    tokio::spawn(cdp_server::serve(cdp_listener, cdp_tx));
    proxy.serve(proxy_listener).await?;
    Ok(())
}

async fn bind(variable: &str, default: u16) -> Result<TcpListener, BoxError> {
    let port = match env::var(variable) {
        Ok(value) => value
            .parse()
            .map_err(|_| format!("{variable} is not a port number: {value}"))?,
        Err(_) => default,
    };
    TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| format!("cannot listen on port {port} ({variable}): {e}").into())
}

/// `PRAWN_WIRE_DIR`, or `~/.prawn-wire`.
fn data_dir() -> Result<PathBuf, BoxError> {
    if let Some(dir) = env::var_os("PRAWN_WIRE_DIR") {
        return Ok(dir.into());
    }
    let home = env::home_dir().ok_or("no home directory: set PRAWN_WIRE_DIR")?;
    Ok(home.join(".prawn-wire"))
}
