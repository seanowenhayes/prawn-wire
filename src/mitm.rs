//! Terminates TLS from the client so that the requests inside can be read and forwarded.

use hyper::{
    Request,
    body::Incoming,
    http::uri::{Authority, Scheme},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};

use crate::{BoxError, ca::CertificateAuthority, forward::Forwarder};

/// Intercept a `CONNECT` tunnel to `authority`.
pub async fn intercept_tunnel<S>(
    client: S,
    authority: Authority,
    ca: &CertificateAuthority,
    forwarder: Forwarder,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = authority.host().trim_matches(['[', ']']);
    let tls = TlsAcceptor::from(ca.server_config(host)?)
        .accept(client)
        .await?;
    serve_decrypted(tls, authority, forwarder).await
}

/// Intercept TLS sent straight to the proxy, taking the destination from its SNI.
pub async fn intercept_direct(
    client: TcpStream,
    ca: &CertificateAuthority,
    forwarder: Forwarder,
) -> Result<(), BoxError> {
    let handshake = LazyConfigAcceptor::new(Default::default(), client).await?;
    let host = handshake
        .client_hello()
        .server_name()
        .ok_or("the TLS client did not say which host it wants (no SNI)")?
        .to_string();
    let tls = handshake.into_stream(ca.server_config(&host)?).await?;
    serve_decrypted(tls, host.parse()?, forwarder).await
}

async fn serve_decrypted<S>(
    client: S,
    authority: Authority,
    forwarder: Forwarder,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |request: Request<Incoming>| {
        let (forwarder, authority) = (forwarder.clone(), authority.clone());
        async move {
            let response = forwarder.forward(request, Scheme::HTTPS, authority).await;
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(client), service)
        .with_upgrades()
        .await?;
    Ok(())
}
