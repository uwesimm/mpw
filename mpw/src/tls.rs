//! TLS support for the HTTP server, behind the `tls` cargo feature.

use anyhow::{Context, Result};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// Load a certificate chain (PEM, possibly multiple certs) and a private key
/// (PEM: PKCS8 / PKCS1 / SEC1) and build the rustls server configuration.
pub fn tls_server_config(cert_path: &str, key_path: &str) -> Result<ServerConfig> {
    let certs_iter = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("reading tls cert '{cert_path}'"))?;
    let mut cert_chain: Vec<CertificateDer<'static>> = Vec::new();
    for cert_res in certs_iter {
        let cert = cert_res.with_context(|| format!("parsing tls cert '{cert_path}'"))?;
        cert_chain.push(cert.to_owned());
    }
    anyhow::ensure!(!cert_chain.is_empty(), "tls cert file is empty");

    // PrivateKeyDer handles PKCS8 / PKCS1 / SEC1 PEM keys.
    let key_der = PrivateKeyDer::from_pem_file(key_path)
        .with_context(|| format!("reading tls key '{key_path}'"))?;

    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .context("creating rustls ServerConfig failed")
}
