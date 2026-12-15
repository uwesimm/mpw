//! Functional tests for the `tls` feature: cert/key loading and a real
//! HTTPS round-trip against the actix server. The whole file is inert
//! without the feature, so `cargo test` (default features) skips it.
#![cfg(feature = "tls")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use actix_web::{web as aw_web, App, HttpServer};
use mpw::{api_generate, index, json_config, tls_server_config};
use rcgen::generate_simple_self_signed;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;

/// Write a fresh self-signed cert/key pair for `localhost` into `dir`.
fn write_self_signed(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    (cert_path, key_path)
}

#[test]
fn tls_server_config_loads_valid_pem_pair() {
    let dir = std::env::temp_dir().join(format!("mpw-tls-ok-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = write_self_signed(&dir);
    let config = tls_server_config(cert.to_str().unwrap(), key.to_str().unwrap());
    assert!(config.is_ok(), "valid pair should load: {:?}", config.err());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn tls_server_config_rejects_swapped_files() {
    let dir = std::env::temp_dir().join(format!("mpw-tls-swap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = write_self_signed(&dir);
    // Key file passed as cert, cert file passed as key: must fail cleanly.
    let err = tls_server_config(key.to_str().unwrap(), cert.to_str().unwrap()).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("tls") || msg.contains("rustls") || msg.contains("ServerConfig"),
        "unexpected error: {msg}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn tls_server_config_rejects_missing_files() {
    let err = tls_server_config("/nonexistent/cert.pem", "/nonexistent/key.pem").unwrap_err();
    assert!(err.to_string().contains("tls cert"), "got: {err:#}");
}

#[test]
fn https_roundtrip_serves_api() {
    let dir = std::env::temp_dir().join(format!("mpw-tls-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_path, key_path) = write_self_signed(&dir);
    let config = tls_server_config(cert_path.to_str().unwrap(), key_path.to_str().unwrap())
        .expect("config from fresh self-signed pair");

    // Ephemeral port: bind once to discover a free port, then reuse it.
    let port = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let p = probe.local_addr().unwrap().port();
        drop(probe);
        p
    };

    let addr = format!("127.0.0.1:{port}");
    // The actix server future runs forever, so the test signals it to stop
    // over a oneshot once the client assertions are done.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_handle = std::thread::spawn(move || {
        let sys = actix_web::rt::System::new();
        sys.block_on(async move {
            let server = HttpServer::new(|| {
                App::new()
                    .app_data(json_config())
                    .route("/", aw_web::get().to(index))
                    .route("/api/generate", aw_web::post().to(api_generate))
            })
            .workers(1)
            .bind_rustls_0_23(&addr, config)
            .expect("bind")
            .run();
            let graceful_handle = server.handle();
            actix_web::rt::spawn(async move {
                // Channel dropped or signalled: stop accepting and shut down.
                let _ = stop_rx.await;
                graceful_handle.stop(true).await;
            });
            server.await.expect("server error");
        });
    });
    // Give the server a moment to enter its accept loop.
    std::thread::sleep(std::time::Duration::from_millis(500));

    // Minimal rustls client trusting only our self-signed cert.
    let cert_pem = std::fs::read_to_string(&cert_path).unwrap();
    let der = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut conn =
        rustls::ClientConnection::new(std::sync::Arc::new(client_config), server_name).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_secs(15)))
        .unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    let body = r#"{"master_password":"password","user":"user","site_name":"example.com","counter":128,"context":"","usage":"a","template":"l"}"#;
    write!(
        tls,
        "POST /api/generate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .unwrap();
    tls.flush().unwrap();

    let mut response = String::new();
    tls.read_to_string(&mut response).unwrap();

    assert!(
        response.starts_with("HTTP/1.1 200 OK"),
        "response: {response}"
    );
    // Known-good value for these inputs (same vector as the API tests).
    assert!(
        response.contains("Cige0%KexdVagd"),
        "wrong password in response: {response}"
    );

    // Tell the server to shut down gracefully (the client connection drops
    // at the end of this scope) so the join below actually returns.
    drop(stop_tx);
    server_handle.join().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}
