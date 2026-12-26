//! Requests that go through the proxy to a real local server, over HTTP and HTTPS.

use std::{net::SocketAddr, time::Duration};

use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::{Request, Response, StatusCode, body::Bytes, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use prawn_wire::{
    ca::CertificateAuthority,
    forward::Forwarder,
    proxy::{Proxy, ProxyEvent},
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type Body = BoxBody<Bytes, std::convert::Infallible>;
type Sender = http1::SendRequest<Body>;

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

const LIMIT: Duration = Duration::from_secs(5);

fn roots(ca: &CertificateAuthority) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.cert_pem().as_bytes()).unwrap())
        .unwrap();
    roots
}

/// A server that hands each connection to `script`, decrypting it first when given a CA.
async fn server<F, Fut>(ca: Option<&CertificateAuthority>, script: F) -> SocketAddr
where
    F: Fn(Box<dyn Stream>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let tls = ca.map(|ca| TlsAcceptor::from(ca.server_config("127.0.0.1").unwrap()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let stream: Box<dyn Stream> = match &tls {
                Some(tls) => Box::new(tls.accept(tcp).await.unwrap()),
                None => Box::new(tcp),
            };
            tokio::spawn(script(stream));
        }
    });
    addr
}

/// An intercepting proxy that trusts `upstream_ca`, and a client connected to it.
struct Setup {
    proxy: SocketAddr,
    trusted: RootCertStore,
    events: mpsc::Receiver<ProxyEvent>,
}

async fn setup(upstream_ca: &CertificateAuthority) -> Setup {
    let (tx, events) = mpsc::channel(256);
    let ca = CertificateAuthority::generate().unwrap();
    let trusted = roots(&ca);
    let proxy = Proxy::new(tx.clone())
        .intercepting(ca)
        .forwarding_with(Forwarder::with_roots(roots(upstream_ca), tx));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(proxy.serve(listener));
    Setup {
        proxy: addr,
        trusted,
        events,
    }
}

impl Setup {
    /// Open a `CONNECT` tunnel and the TLS session inside it.
    async fn https(&self, target: SocketAddr) -> Sender {
        let mut tcp = TcpStream::connect(self.proxy).await.unwrap();
        tcp.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let head = read_head(&mut tcp).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let config = ClientConfig::builder()
            .with_root_certificates(self.trusted.clone())
            .with_no_client_auth();
        let tls = TlsConnector::from(std::sync::Arc::new(config))
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
            .unwrap();
        handshake(tls).await
    }

    async fn http(&self) -> Sender {
        handshake(TcpStream::connect(self.proxy).await.unwrap()).await
    }

    /// The events about requests, up to and including the end of one.
    async fn request_events(&mut self) -> Vec<ProxyEvent> {
        let mut seen = vec![];
        loop {
            let event = timeout(LIMIT, self.events.recv()).await.unwrap().unwrap();
            let last = matches!(
                event,
                ProxyEvent::MitmFinished { .. } | ProxyEvent::RequestFailed { .. }
            );
            if last
                || matches!(
                    event,
                    ProxyEvent::MitmRequest { .. } | ProxyEvent::MitmResponse { .. }
                )
            {
                seen.push(event);
            }
            if last {
                return seen;
            }
        }
    }
}

async fn handshake(io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Sender {
    let (sender, connection) = http1::handshake(TokioIo::new(io)).await.unwrap();
    tokio::spawn(connection.with_upgrades());
    sender
}

async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> String {
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

fn get(uri: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::HOST, "test.local")
        .body(Empty::new().boxed())
        .unwrap()
}

async fn text(response: Response<hyper::body::Incoming>) -> String {
    let body = timeout(LIMIT, response.into_body().collect())
        .await
        .unwrap();
    String::from_utf8(body.unwrap().to_bytes().to_vec()).unwrap()
}

#[tokio::test]
async fn chunked_responses_arrive_intact_and_the_connection_stays_usable() {
    let ca = CertificateAuthority::generate().unwrap();
    let addr = server(Some(&ca), |mut stream| async move {
        loop {
            read_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                      6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
        }
    })
    .await;
    let mut setup = setup(&ca).await;
    let mut client = setup.https(addr).await;

    let mut ids = vec![];
    for path in ["/one", "/two"] {
        client.ready().await.unwrap();
        let response = client.send_request(get(path)).await.unwrap();
        assert_eq!(text(response).await, "hello world");

        let events = setup.request_events().await;
        let [
            ProxyEvent::MitmRequest { id, url, .. },
            ProxyEvent::MitmResponse { status: 200, .. },
            ProxyEvent::MitmFinished { body_size: 11, .. },
        ] = &events[..]
        else {
            panic!("{}", serde_json::to_string(&events).unwrap());
        };
        assert_eq!(url, &format!("https://{addr}{path}"));
        ids.push(id.clone());
    }
    assert_ne!(ids[0], ids[1], "each request needs its own id");
}

#[tokio::test]
async fn the_first_chunk_arrives_before_the_response_ends() {
    let ca = CertificateAuthority::generate().unwrap();
    let addr = server(Some(&ca), |mut stream| async move {
        read_head(&mut stream).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        std::future::pending::<()>().await;
    })
    .await;
    let setup = setup(&ca).await;
    let mut client = setup.https(addr).await;

    let response = timeout(LIMIT, client.send_request(get("/"))).await.unwrap();
    let mut body = response.unwrap().into_body();
    let frame = timeout(LIMIT, body.frame()).await.unwrap().unwrap();
    assert_eq!(frame.unwrap().into_data().unwrap(), "first");
}

#[tokio::test]
async fn large_request_bodies_arrive_whole() {
    const SIZE: usize = 1024 * 1024;
    let ca = CertificateAuthority::generate().unwrap();
    let addr = server(Some(&ca), |mut stream| async move {
        let head = read_head(&mut stream).await.to_lowercase();
        assert!(head.contains(&format!("content-length: {SIZE}")), "{head}");
        let mut body = vec![0; SIZE];
        stream.read_exact(&mut body).await.unwrap();
        let intact = body.iter().enumerate().all(|(i, b)| *b == (i % 251) as u8);
        let reply = if intact { "intact" } else { "broken" };
        stream
            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n{reply}").as_bytes())
            .await
            .unwrap();
        stream.flush().await.unwrap();
    })
    .await;
    let setup = setup(&ca).await;
    let mut client = setup.https(addr).await;

    let body: Vec<u8> = (0..SIZE).map(|i| (i % 251) as u8).collect();
    let request = Request::post("/upload")
        .header(header::HOST, "test.local")
        .body(Full::from(body).boxed())
        .unwrap();
    let response = timeout(LIMIT, client.send_request(request)).await.unwrap();
    assert_eq!(text(response.unwrap()).await, "intact");
}

#[tokio::test]
async fn plain_http_is_forwarded_without_connection_headers() {
    let addr = server(None, |mut stream| async move {
        let head = read_head(&mut stream).await;
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{head}",
                    head.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    })
    .await;
    let mut setup = setup(&CertificateAuthority::generate().unwrap()).await;
    let mut client = setup.http().await;

    let mut request = get(&format!("http://{addr}/path?q=1"));
    let headers = request.headers_mut();
    headers.insert("proxy-connection", "keep-alive".parse().unwrap());
    headers.insert("connection", "x-private".parse().unwrap());
    headers.insert("x-private", "1".parse().unwrap());
    headers.insert("x-public", "1".parse().unwrap());
    let seen = text(client.send_request(request).await.unwrap())
        .await
        .to_lowercase();

    assert!(seen.starts_with("get /path?q=1 http/1.1\r\n"), "{seen}");
    assert!(seen.contains("host: test.local"), "{seen}");
    assert!(seen.contains("x-public"), "{seen}");
    assert!(!seen.contains("proxy-connection"), "{seen}");
    assert!(!seen.contains("x-private"), "{seen}");
    assert_eq!(setup.request_events().await.len(), 3);
}

#[tokio::test]
async fn websocket_style_upgrades_are_relayed() {
    let ca = CertificateAuthority::generate().unwrap();
    let addr = server(Some(&ca), |mut stream| async move {
        let head = read_head(&mut stream).await.to_lowercase();
        assert!(head.contains("upgrade: echo"), "{head}");
        stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n",
            )
            .await
            .unwrap();
        let mut ping = [0; 4];
        stream.read_exact(&mut ping).await.unwrap();
        stream.write_all(&ping).await.unwrap();
        stream.flush().await.unwrap();
        // Stay open until the client leaves.
        let _ = stream.read_u8().await;
    })
    .await;
    let setup = setup(&ca).await;
    let mut client = setup.https(addr).await;

    let mut request = get("/socket");
    let headers = request.headers_mut();
    headers.insert(header::CONNECTION, "Upgrade".parse().unwrap());
    headers.insert(header::UPGRADE, "echo".parse().unwrap());
    let response = client.send_request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

    let upgraded = timeout(LIMIT, hyper::upgrade::on(response)).await.unwrap();
    let mut upgraded = TokioIo::new(upgraded.unwrap());
    upgraded.write_all(b"ping").await.unwrap();
    upgraded.flush().await.unwrap();
    let mut echo = [0; 4];
    timeout(LIMIT, upgraded.read_exact(&mut echo))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&echo, b"ping");
}

#[tokio::test]
async fn an_unreachable_server_gives_502_and_a_failure_event() {
    let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = unused.local_addr().unwrap();
    drop(unused);
    let mut setup = setup(&CertificateAuthority::generate().unwrap()).await;
    let mut client = setup.https(addr).await;

    let response = client.send_request(get("/")).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let events = setup.request_events().await;
    assert!(matches!(
        events.last(),
        Some(ProxyEvent::RequestFailed { .. })
    ));
}

#[test]
fn the_ca_is_kept_between_runs_and_its_key_is_private() {
    let dir = std::env::temp_dir().join(format!("prawn-wire-test-{}", std::process::id()));
    let first = CertificateAuthority::load_or_create(&dir).unwrap();
    let second = CertificateAuthority::load_or_create(&dir).unwrap();
    assert_eq!(first.cert_pem(), second.cert_pem());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("ca-key.pem"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    std::fs::remove_file(CertificateAuthority::cert_path(&dir)).unwrap();
    assert!(
        CertificateAuthority::load_or_create(&dir).is_err(),
        "a key without its certificate must not be replaced silently"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
