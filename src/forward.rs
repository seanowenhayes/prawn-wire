//! Sends requests on to the real server and reports what passes through.
//!
//! Bodies are streamed in both directions and never collected in memory.

use std::{
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll, ready},
};

use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Request, Response, StatusCode, Uri, Version,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    http::uri::{Authority, PathAndQuery, Scheme},
    upgrade::OnUpgrade,
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
};
use rustls::{ClientConfig, RootCertStore};
use tokio::sync::mpsc;

use crate::{BoxError, proxy::ProxyEvent};

pub type ResponseBody = UnsyncBoxBody<Bytes, hyper::Error>;

pub fn text_response(status: StatusCode, text: impl Into<Bytes>) -> Response<ResponseBody> {
    let body = Full::new(text.into()).map_err(|never| match never {});
    let mut response = Response::new(body.boxed_unsync());
    *response.status_mut() = status;
    response
}

#[derive(Clone)]
pub struct Forwarder {
    client: Client<HttpsConnector<HttpConnector>, Incoming>,
    events: mpsc::Sender<ProxyEvent>,
}

impl Forwarder {
    /// A forwarder that trusts the usual public certificate authorities.
    pub fn new(events: mpsc::Sender<ProxyEvent>) -> Self {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(roots, events)
    }

    pub fn with_roots(roots: RootCertStore, events: mpsc::Sender<ProxyEvent>) -> Self {
        let tls = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        let client = Client::builder(TokioExecutor::new())
            .http1_preserve_header_case(true)
            .build(connector);
        Self { client, events }
    }

    /// Forward one request. Failures come back to the client as `502 Bad Gateway`.
    pub async fn forward(
        &self,
        mut request: Request<Incoming>,
        scheme: Scheme,
        authority: Authority,
    ) -> Response<ResponseBody> {
        let id = next_id();
        let uri = match target_uri(&request, scheme, &authority) {
            Ok(uri) => uri,
            Err(e) => return text_response(StatusCode::BAD_REQUEST, e.to_string()),
        };
        self.emit(ProxyEvent::MitmRequest {
            id: id.clone(),
            method: request.method().to_string(),
            url: uri.to_string(),
            headers: header_pairs(request.headers()),
        })
        .await;

        let upgrading = request.headers().contains_key(header::UPGRADE);
        let client_upgrade = upgrading.then(|| hyper::upgrade::on(&mut request));
        strip_hop_by_hop(request.headers_mut(), upgrading);
        *request.uri_mut() = uri;
        *request.version_mut() = Version::HTTP_11;

        let mut response = match self.client.request(request).await {
            Ok(response) => response,
            Err(e) => {
                let error = with_causes(&e);
                tracing::warn!("{authority}: {error}");
                let reply = text_response(StatusCode::BAD_GATEWAY, format!("prawn-wire: {error}"));
                self.emit(ProxyEvent::RequestFailed { id, error }).await;
                return reply;
            }
        };

        self.emit(ProxyEvent::MitmResponse {
            id: id.clone(),
            status: response.status().as_u16(),
            status_text: response
                .status()
                .canonical_reason()
                .unwrap_or_default()
                .to_string(),
            headers: header_pairs(response.headers()),
        })
        .await;

        let switching = response.status() == StatusCode::SWITCHING_PROTOCOLS;
        strip_hop_by_hop(response.headers_mut(), switching);
        if let (true, Some(client)) = (switching, client_upgrade) {
            let server = hyper::upgrade::on(&mut response);
            tokio::spawn(relay_upgraded(client, server, id, self.events.clone()));
            return response.map(|body| body.boxed_unsync());
        }

        let events = self.events.clone();
        response.map(|inner| {
            ObservedBody {
                inner,
                id,
                events,
                bytes: 0,
                ended: false,
                error: None,
            }
            .boxed_unsync()
        })
    }

    async fn emit(&self, event: ProxyEvent) {
        let _ = self.events.send(event).await;
    }
}

fn next_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    // The prefix keeps these apart from the ids given to blind tunnels in `cdp`.
    format!("mitm-{}", NEXT.fetch_add(1, Ordering::Relaxed))
}

/// The absolute URL of a request, without the port when it is the scheme's default.
fn target_uri(
    request: &Request<Incoming>,
    scheme: Scheme,
    authority: &Authority,
) -> Result<Uri, BoxError> {
    let default_port = if scheme == Scheme::HTTPS { 443 } else { 80 };
    let authority = match authority.port_u16() {
        Some(port) if port != default_port => format!("{}:{port}", authority.host()),
        _ => authority.host().to_string(),
    };
    let path = request
        .uri()
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    Ok(Uri::builder()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path)
        .build()?)
}

/// Remove headers that describe one connection rather than the message. Hyper adds back the
/// framing each side needs.
fn strip_hop_by_hop(headers: &mut HeaderMap, keep_upgrade: bool) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .filter(|name| name != header::UPGRADE)
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "transfer-encoding",
    ] {
        headers.remove(name);
    }
    if keep_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(header::UPGRADE);
    }
}

fn header_pairs(headers: &HeaderMap) -> std::collections::HashMap<String, String> {
    let mut pairs = std::collections::HashMap::<String, String>::new();
    for (name, value) in headers {
        let value = String::from_utf8_lossy(value.as_bytes());
        pairs
            .entry(name.to_string())
            // DevTools shows repeated headers, such as Set-Cookie, one per line.
            .and_modify(|all| {
                all.push('\n');
                all.push_str(&value);
            })
            .or_insert_with(|| value.to_string());
    }
    pairs
}

fn with_causes(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Carry bytes both ways after a `101 Switching Protocols`, as WebSockets need.
async fn relay_upgraded(
    client: OnUpgrade,
    server: OnUpgrade,
    id: String,
    events: mpsc::Sender<ProxyEvent>,
) {
    let relayed = async {
        let (client, server) = tokio::try_join!(client, server)?;
        let (mut client, mut server) = (TokioIo::new(client), TokioIo::new(server));
        let (_, received) = tokio::io::copy_bidirectional(&mut client, &mut server).await?;
        Ok::<_, BoxError>(received)
    };
    let event = match relayed.await {
        Ok(body_size) => ProxyEvent::MitmFinished { id, body_size },
        Err(e) => ProxyEvent::RequestFailed {
            id,
            error: e.to_string(),
        },
    };
    let _ = events.send(event).await;
}

/// Passes a response body through unchanged, counts it, and reports how it ended.
struct ObservedBody {
    inner: Incoming,
    id: String,
    events: mpsc::Sender<ProxyEvent>,
    bytes: u64,
    ended: bool,
    error: Option<String>,
}

impl Body for ObservedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match &frame {
            Some(Ok(frame)) => {
                self.bytes += frame.data_ref().map_or(0, |data| data.len() as u64);
            }
            Some(Err(e)) => self.error = Some(with_causes(e)),
            None => self.ended = true,
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Hyper drops a body when it is done with it, whether it was read to the end or abandoned.
impl Drop for ObservedBody {
    fn drop(&mut self) {
        let id = std::mem::take(&mut self.id);
        let event = if let Some(error) = self.error.take() {
            ProxyEvent::RequestFailed { id, error }
        } else if self.ended || self.inner.is_end_stream() {
            ProxyEvent::MitmFinished {
                id,
                body_size: self.bytes,
            }
        } else {
            ProxyEvent::RequestFailed {
                id,
                error: "the client closed the connection".into(),
            }
        };
        let events = self.events.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { events.send(event).await });
        }
    }
}
