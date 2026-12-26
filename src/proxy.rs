//! The proxy listener.
//!
//! - Plain HTTP requests are forwarded and reported.
//! - `CONNECT` tunnels are passed through unread, or decrypted when interception is on.
//! - TLS sent straight to the proxy is decrypted, and needs interception to be on.

use std::{collections::HashMap, convert::Infallible, net::SocketAddr, sync::Arc};

use http_body_util::{BodyExt, Empty};
use hyper::{
    Method, Request, Response, StatusCode,
    body::Incoming,
    http::uri::{Authority, Scheme},
    server::conn::http1,
    service::service_fn,
    upgrade::Upgraded,
};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

use crate::{
    BoxError,
    ca::CertificateAuthority,
    forward::{Forwarder, ResponseBody, text_response},
    mitm,
};

/// Events emitted by the proxy server.  The caller passes a sender so these can
/// be received asynchronously.
#[derive(Clone, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "event",
    content = "data"
)]
pub enum ProxyEvent {
    Started(SocketAddr),
    ConnectionAccepted(SocketAddr),
    ConnectionError(String),
    Tunnel {
        addr: String,
        from_client: u64,
        from_server: u64,
    },
    RequestReceived {
        method: String,
        uri: String,
        headers: HashMap<String, String>,
    },
    MitmRequest {
        id: String,
        method: String,
        url: String,
        headers: HashMap<String, String>,
    },
    MitmResponse {
        id: String,
        status: u16,
        status_text: String,
        headers: HashMap<String, String>,
    },
    /// The response body has been passed on in full.
    MitmFinished {
        id: String,
        body_size: u64,
    },
    RequestFailed {
        id: String,
        error: String,
    },
}

#[derive(Clone)]
pub struct Proxy {
    events: mpsc::Sender<ProxyEvent>,
    forwarder: Forwarder,
    ca: Option<Arc<CertificateAuthority>>,
}

impl Proxy {
    /// A proxy that passes HTTPS through without reading it.
    pub fn new(events: mpsc::Sender<ProxyEvent>) -> Self {
        Self {
            forwarder: Forwarder::new(events.clone()),
            events,
            ca: None,
        }
    }

    /// Decrypt HTTPS, using certificates signed by `ca`.
    pub fn intercepting(mut self, ca: CertificateAuthority) -> Self {
        self.ca = Some(Arc::new(ca));
        self
    }

    /// Replace how requests reach real servers, for example to trust a private CA.
    pub fn forwarding_with(mut self, forwarder: Forwarder) -> Self {
        self.forwarder = forwarder;
        self
    }

    /// Accept connections until the task is dropped.
    pub async fn serve(self, listener: TcpListener) -> std::io::Result<()> {
        self.emit(ProxyEvent::Started(listener.local_addr()?)).await;
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    // Usually a passing condition, such as too many open files.
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let proxy = self.clone();
            tokio::spawn(async move {
                proxy.emit(ProxyEvent::ConnectionAccepted(peer)).await;
                if let Err(e) = proxy.clone().handle_connection(stream).await {
                    proxy.report_error(&format!("{peer}"), e).await;
                }
            });
        }
    }

    async fn handle_connection(self, stream: TcpStream) -> Result<(), BoxError> {
        // A TLS connection opens with a handshake record: 0x16, then major version 0x03.
        let mut probe = [0u8; 2];
        if stream.peek(&mut probe).await? == 2 && probe == [0x16, 0x03] {
            let ca = self
                .ca
                .ok_or("direct TLS connections need MITM_MODE=true")?;
            return mitm::intercept_direct(stream, &ca, self.forwarder).await;
        }

        let service = service_fn(move |request| {
            let proxy = self.clone();
            async move { Ok::<_, Infallible>(proxy.handle_request(request).await) }
        });
        http1::Builder::new()
            .preserve_header_case(true)
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await?;
        Ok(())
    }

    async fn handle_request(&self, request: Request<Incoming>) -> Response<ResponseBody> {
        let authority = request.uri().authority().cloned();
        match authority {
            Some(authority) if request.method() == Method::CONNECT => {
                self.connect(request, authority).await
            }
            Some(authority) => {
                let scheme = request.uri().scheme().cloned().unwrap_or(Scheme::HTTP);
                self.forwarder.forward(request, scheme, authority).await
            }
            // Not a proxy request: someone opened the proxy's own address.
            None => text_response(StatusCode::OK, "Hello, World!"),
        }
    }

    async fn connect(
        &self,
        request: Request<Incoming>,
        authority: Authority,
    ) -> Response<ResponseBody> {
        // When intercepting, the requests inside the tunnel are reported instead.
        if self.ca.is_none() {
            self.emit(ProxyEvent::RequestReceived {
                method: request.method().to_string(),
                uri: request.uri().to_string(),
                headers: request
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                    .collect(),
            })
            .await;
        }

        let proxy = self.clone();
        tokio::spawn(async move {
            let target = authority.to_string();
            if let Err(e) = proxy.run_tunnel(request, authority).await {
                proxy.report_error(&target, e).await;
            }
        });
        Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync())
    }

    async fn run_tunnel(
        &self,
        request: Request<Incoming>,
        authority: Authority,
    ) -> Result<(), BoxError> {
        let client = TokioIo::new(hyper::upgrade::on(request).await?);
        match &self.ca {
            Some(ca) => mitm::intercept_tunnel(client, authority, ca, self.forwarder.clone()).await,
            None => self.pass_through(client, authority.to_string()).await,
        }
    }

    async fn pass_through(
        &self,
        mut client: TokioIo<Upgraded>,
        addr: String,
    ) -> Result<(), BoxError> {
        let mut server = TcpStream::connect(&addr).await?;
        let (from_client, from_server) =
            tokio::io::copy_bidirectional(&mut client, &mut server).await?;
        self.emit(ProxyEvent::Tunnel {
            addr,
            from_client,
            from_server,
        })
        .await;
        Ok(())
    }

    async fn report_error(&self, context: &str, error: BoxError) {
        tracing::warn!("{context}: {error}");
        self.emit(ProxyEvent::ConnectionError(format!("{context}: {error}")))
            .await;
    }

    async fn emit(&self, event: ProxyEvent) {
        let _ = self.events.send(event).await;
    }
}

#[cfg(test)]
mod tests {
    use super::ProxyEvent;
    use std::collections::HashMap;
    use std::net::SocketAddr;

    #[test]
    fn proxy_event_serde_roundtrip() {
        let started: SocketAddr = "127.0.0.1:3003".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:51000".parse().unwrap();
        let cases = vec![
            ProxyEvent::Started(started),
            ProxyEvent::ConnectionAccepted(peer),
            ProxyEvent::ConnectionError("eof".into()),
            ProxyEvent::Tunnel {
                addr: "example.com:443".into(),
                from_client: 10,
                from_server: 20,
            },
            ProxyEvent::RequestReceived {
                method: "GET".into(),
                uri: "http://example.com/path".into(),
                headers: HashMap::from([("host".into(), "example.com".into())]),
            },
        ];
        for ev in cases {
            let json = serde_json::to_string(&ev).unwrap();
            let back: ProxyEvent = serde_json::from_str(&json).unwrap();
            assert_eq!(
                serde_json::to_value(&ev).unwrap(),
                serde_json::to_value(&back).unwrap()
            );
        }
    }
}
