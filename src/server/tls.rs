use std::fs;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hickory_net::tls::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::time::{MissedTickBehavior, interval};
use tracing::{info, info_span, warn};

use super::TlsSettings;
use super::error::{Result, ServerError};
use super::metrics::{self, ReloadOutcome};
use crate::error::ErrorChain;

/// The files change about every two months and are a few KB, so reading them
/// each minute costs nothing and a renewal is served within one.
const RELOAD_INTERVAL: Duration = Duration::from_secs(60);

/// Hands every TLS handshake the certificate loaded last.
#[derive(Debug)]
struct CertificateResolver(Arc<ArcSwap<CertifiedKey>>);

impl ResolvesServerCert for CertificateResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.load_full())
    }
}

/// Keeps the certificate `DoT` and `DoH` present in step with its files, so a
/// renewal needs no restart.
#[derive(Debug)]
pub(crate) struct CertificateReloader {
    settings: TlsSettings,
    certified_key: Arc<ArcSwap<CertifiedKey>>,
    /// Of the contents last read rather than of modification times, which
    /// `cp -p` and `rsync -t` carry over to a replacement.
    files_digest: u64,
}

impl CertificateReloader {
    /// # Errors
    ///
    /// Fails if either file can't be read or parsed, or if the key doesn't
    /// belong to the certificate: without a certificate no TLS listener can
    /// serve.
    pub(super) fn load(settings: TlsSettings) -> Result<Self> {
        let files = read_files(&settings)?;
        let certified_key = certified_key(&settings, &files)?;
        metrics::certificate_loaded();
        info!(path = %settings.certificate.display(), "loaded TLS certificate");
        Ok(Self {
            files_digest: digest(&files),
            certified_key: Arc::new(ArcSwap::from_pointee(certified_key)),
            settings,
        })
    }

    /// For hickory's listeners; every one it is handed follows reloads.
    pub(super) fn resolver(&self) -> Arc<dyn ResolvesServerCert> {
        Arc::new(CertificateResolver(Arc::clone(&self.certified_key)))
    }

    /// Checks the files every minute and swaps in a changed certificate.
    /// Never returns.
    pub(crate) async fn reload_loop(mut self) {
        let mut ticker = interval(RELOAD_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The first tick is immediate, and `load` has just read the files.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            self.reload_if_changed();
        }
    }

    /// A pair that fails keeps the certificate in use. It is retried once
    /// either file changes again rather than every tick, since a renewal
    /// writes the two files one after the other and the second write is the
    /// change that completes it.
    fn reload_if_changed(&mut self) {
        let files = match read_files(&self.settings) {
            Ok(files) => files,
            Err(err) => {
                metrics::certificate_reload(ReloadOutcome::Error);
                warn!(error = %ErrorChain(&err), "failed to read TLS certificate files");
                return;
            }
        };
        let files_digest = digest(&files);
        if files_digest == self.files_digest {
            return;
        }
        self.files_digest = files_digest;

        let _span = info_span!("reload_tls_certificate", sampling.priority = 1).entered();
        match certified_key(&self.settings, &files) {
            Ok(certified_key) => {
                self.certified_key.store(Arc::new(certified_key));
                metrics::certificate_reload(ReloadOutcome::Ok);
                metrics::certificate_loaded();
                info!(path = %self.settings.certificate.display(), "reloaded TLS certificate");
            }
            Err(err) => {
                metrics::certificate_reload(ReloadOutcome::Error);
                warn!(error = %ErrorChain(&err), "failed to reload TLS certificate");
            }
        }
    }
}

/// The PEM contents of the certificate and private key files.
struct CertificateFiles {
    certificate_pem: Vec<u8>,
    private_key_pem: Vec<u8>,
}

/// Blocks, which two small files read once a minute can afford.
fn read_files(settings: &TlsSettings) -> Result<CertificateFiles> {
    let certificate_pem =
        fs::read(&settings.certificate).map_err(|source| ServerError::ReadCertificate {
            path: settings.certificate.clone(),
            source,
        })?;
    let private_key_pem =
        fs::read(&settings.private_key).map_err(|source| ServerError::ReadPrivateKey {
            path: settings.private_key.clone(),
            source,
        })?;
    Ok(CertificateFiles {
        certificate_pem,
        private_key_pem,
    })
}

fn digest(files: &CertificateFiles) -> u64 {
    let mut hasher = DefaultHasher::new();
    files.certificate_pem.hash(&mut hasher);
    files.private_key_pem.hash(&mut hasher);
    hasher.finish()
}

/// Checks the key against the certificate, so a mismatched pair fails here
/// rather than in every handshake.
fn certified_key(settings: &TlsSettings, files: &CertificateFiles) -> Result<CertifiedKey> {
    let certificate_chain = CertificateDer::pem_slice_iter(&files.certificate_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|source| ServerError::ParseCertificate {
            path: settings.certificate.clone(),
            source,
        })?;
    if certificate_chain.is_empty() {
        return Err(ServerError::NoCertificate {
            path: settings.certificate.clone(),
        });
    }
    let private_key = PrivateKeyDer::from_pem_slice(&files.private_key_pem).map_err(|source| {
        ServerError::ParsePrivateKey {
            path: settings.private_key.clone(),
            source,
        }
    })?;
    CertifiedKey::from_der(certificate_chain, private_key, &default_provider()).map_err(|source| {
        ServerError::UnusableKey {
            certificate: settings.certificate.clone(),
            private_key: settings.private_key.clone(),
            source,
        }
    })
}

#[cfg(test)]
#[path = "tests/tls.rs"]
mod tests;
