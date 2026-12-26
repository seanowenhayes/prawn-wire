//! The local certificate authority that signs a certificate for each intercepted host.
//!
//! The CA is saved to disk, so it only has to be trusted once.

use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

use crate::BoxError;

const CERT_FILE: &str = "ca.pem";
const KEY_FILE: &str = "ca-key.pem";

/// Some clients, Apple's included, reject certificates valid for much longer than a year.
const LEAF_LIFETIME: Duration = Duration::days(365);

pub struct CertificateAuthority {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    server_configs: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl CertificateAuthority {
    /// Create a new CA that exists only in memory.
    pub fn generate() -> Result<Self, BoxError> {
        let key = KeyPair::generate()?;
        let cert_pem = ca_params()?.self_signed(&key)?.pem();
        Self::from_parts(cert_pem, key)
    }

    /// Load the CA saved in `dir`, creating it on first use.
    pub fn load_or_create(dir: &Path) -> Result<Self, BoxError> {
        let (cert_path, key_path) = (Self::cert_path(dir), dir.join(KEY_FILE));

        match (cert_path.exists(), key_path.exists()) {
            (true, true) => {
                let key = KeyPair::from_pem(&fs::read_to_string(&key_path)?)?;
                Self::from_parts(fs::read_to_string(&cert_path)?, key)
            }
            (false, false) => {
                let ca = Self::generate()?;
                fs::create_dir_all(dir)?;
                write_private(&key_path, &ca.issuer.key().serialize_pem())?;
                fs::write(&cert_path, &ca.cert_pem)?;
                Ok(ca)
            }
            _ => Err(format!(
                "{} must hold both {CERT_FILE} and {KEY_FILE}; delete the one that is left to start again",
                dir.display()
            )
            .into()),
        }
    }

    /// Where the certificate that clients must trust is saved.
    pub fn cert_path(dir: &Path) -> PathBuf {
        dir.join(CERT_FILE)
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// TLS settings that present a certificate for `host` (a DNS name or IP address).
    pub fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>, BoxError> {
        let mut configs = self.server_configs.lock().expect("certificate cache lock");
        if let Some(config) = configs.get(host) {
            return Ok(config.clone());
        }

        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.not_before = OffsetDateTime::now_utc() - Duration::days(1);
        params.not_after = params.not_before + LEAF_LIFETIME;

        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key)?,
        );
        configs.insert(host.to_string(), config.clone());
        Ok(config)
    }

    fn from_parts(cert_pem: String, key: KeyPair) -> Result<Self, BoxError> {
        Ok(Self {
            issuer: Issuer::new(ca_params()?, key),
            cert_pem,
            server_configs: Mutex::default(),
        })
    }
}

/// The name and usages must stay the same between runs: certificates are matched to a saved
/// CA by its name.
fn ca_params() -> Result<CertificateParams, rcgen::Error> {
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "prawn-wire CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "prawn-wire");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    Ok(params)
}

/// Write a file that only the current user can read.
fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(contents.as_bytes())
}
