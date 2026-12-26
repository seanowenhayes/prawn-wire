# prawn-wire

A fast, headless Rust MITM (man-in-the-middle) proxy for inspecting HTTP/HTTPS traffic. Designed for developers who want to observe what a BFF (Backend for Frontend) or any HTTP client is actually sending — without a custom UI. Traffic is surfaced directly in browser DevTools via the Chrome DevTools Protocol (CDP).

![Requests from curl, including a failed one, in the Chrome DevTools Network tab](docs/network.png)

## Goal

Intercept and inspect outbound HTTP/HTTPS requests from a local service. Instead of building a bespoke UI, the proxy speaks CDP so you can use the browser's built-in **Network tab** — filterable, searchable, HAR-exportable, already familiar.

## Architecture

```
Your BFF / HTTP client
        │  (configured to use localhost:3003 as proxy)
        ▼
┌───────────────────────┐
│   prawn-wire          │
│   MITM proxy          │
│   - HTTP CONNECT      │
│   - Tunnel forwarding │
│   - Event emission    │
└──────────┬────────────┘
           │  CDP (Chrome DevTools Protocol)
           ▼
  Browser DevTools Network tab
```

## Folder Structure

```
prawn-wire/
├── src/
│   ├── lib.rs       # Public API: start()
│   ├── main.rs      # CLI entry point
│   ├── proxy.rs     # HTTP proxy logic (CONNECT tunneling, event emission)
│   ├── mitm.rs      # TLS termination for intercepted connections
│   ├── forward.rs   # Streams requests to the real server and reports them
│   ├── ca.rs        # The saved CA and the certificates it signs
│   ├── cdp.rs       # Bridge: ProxyEvent → CDP Network.* JSON
│   └── cdp_server.rs# CDP target server (chrome://inspect connects here)
└── Cargo.toml
```

## Quick Start

### Prerequisites

- Rust 1.85+ (2024 edition)

### Run (blind tunneling — default)

```bash
cargo run
# Proxy starts on localhost:3003
```

Configure your HTTP client or BFF to use `http://127.0.0.1:3003` as its proxy.

Plain HTTP requests are always visible. In blind mode, CONNECT tunnels pipe raw bytes — you can see the target host:port but not the actual HTTP requests inside.

### Run (MITM mode — full HTTP visibility)

```bash
MITM_MODE=true cargo run
```

In MITM mode, the proxy terminates TLS with a dynamically generated certificate, parses the decrypted HTTP requests/responses, and re-encrypts to the real server. This gives full request/response visibility in DevTools.

**You must trust the generated CA certificate** in your client to avoid certificate warnings. It is created on first use and kept in `~/.prawn-wire/ca.pem`, so you only trust it once:

```bash
curl -x http://127.0.0.1:3003 --cacert ~/.prawn-wire/ca.pem https://example.com
```

Anyone who has `~/.prawn-wire/ca-key.pem` can impersonate any site to clients that trust this CA. Keep it private, and remove the trust when you no longer need it.

### Environment Variables

```
PROXY_SERVER_PORT=3003   # Port the proxy listens on (default: 3003)
MITM_MODE=true           # Enable full TLS termination / HTTP parsing (default: false)
CDP_SERVER_PORT=9222     # Port the CDP target server listens on (default: 9222)
PRAWN_WIRE_DIR=...       # Where the CA is kept (default: ~/.prawn-wire)
```

## Events

The proxy emits structured events via a tokio channel as it runs:

| Event | Description |
|---|---|
| `Started(addr)` | Proxy is listening |
| `ConnectionAccepted(addr)` | Client connected |
| `RequestReceived { method, uri, headers }` | CONNECT tunnel requested (blind mode) |
| `Tunnel { addr, from_client, from_server }` | Tunnel closed, bytes transferred (blind mode) |
| `MitmRequest { id, method, url, headers }` | Request read, from plain HTTP or decrypted HTTPS |
| `MitmResponse { id, status, status_text, headers }` | Response headers received |
| `MitmFinished { id, body_size }` | Response body passed on in full |
| `RequestFailed { id, error }` | The server could not be reached, or the response was cut short |
| `ConnectionError(msg)` | Connection or upgrade failed |

## Known limits

- HTTP/1.1 only. Clients that insist on HTTP/2 will not connect in MITM mode.
- DevTools shows headers, status and sizes, but not request or response bodies.
- Real servers are checked against the public certificate authorities, so an upstream with
  a private or self-signed certificate gives a `502`.

## Roadmap

- ~~CDP integration — expose intercepted requests in browser DevTools Network tab~~
- ~~Request/response visibility (TLS termination / MITM cert)~~
- Request filtering and rewriting
- HAR export
- HTTP/2 support

## Credits

The `CONNECT` handling started from the
[axum http-proxy example](https://github.com/tokio-rs/axum/tree/main/examples/http-proxy).

## Licence

[MIT](LICENSE)
