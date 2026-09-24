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
mod tests {
    use std::path::{Path, PathBuf};

    use metrics_util::CompositeKey;
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

    fn fixture(name: &str) -> PathBuf {
        Path::new(FIXTURES).join(name)
    }

    fn settings(certificate: &str, private_key: &str) -> TlsSettings {
        TlsSettings {
            certificate: fixture(certificate),
            private_key: fixture(private_key),
        }
    }

    fn fixture_certificate(name: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_file(fixture(name)).unwrap()
    }

    /// The leaf certificate the next handshake would present.
    fn served(certificate_reloader: &CertificateReloader) -> CertificateDer<'static> {
        certificate_reloader.certified_key.load().cert[0].clone()
    }

    /// A directory of this test's own, holding copies it can replace.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(test_name: &str) -> Self {
            let path = std::env::temp_dir()
                .join(format!("regate53-tls-{}-{test_name}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn settings(&self) -> TlsSettings {
            TlsSettings {
                certificate: self.0.join("certificate.pem"),
                private_key: self.0.join("private_key.pem"),
            }
        }

        fn install(&self, certificate: &str, private_key: &str) {
            let settings = self.settings();
            fs::copy(fixture(certificate), settings.certificate).unwrap();
            fs::copy(fixture(private_key), settings.private_key).unwrap();
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    /// Reloads into a recorder of its own, whose snapshot it returns.
    fn reload_recorded(
        certificate_reloader: &mut CertificateReloader,
    ) -> Vec<(CompositeKey, DebugValue)> {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        ::metrics::with_local_recorder(&recorder, || {
            certificate_reloader.reload_if_changed();
        });
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .map(|(key, _, _, value)| (key, value))
            .collect()
    }

    fn reloads(recorded: &[(CompositeKey, DebugValue)], outcome: &str) -> u64 {
        recorded
            .iter()
            .find_map(|(key, value)| {
                let key = key.key();
                let has_outcome = key
                    .labels()
                    .any(|label| label.key() == "outcome" && label.value() == outcome);
                match value {
                    DebugValue::Counter(count)
                        if key.name() == "regate53_tls_certificate_reloads_total"
                            && has_outcome =>
                    {
                        Some(*count)
                    }
                    _ => None,
                }
            })
            .unwrap_or(0)
    }

    fn loaded_timestamp(recorded: &[(CompositeKey, DebugValue)]) -> Option<f64> {
        recorded.iter().find_map(|(key, value)| match value {
            DebugValue::Gauge(gauge)
                if key.key().name() == "regate53_tls_certificate_loaded_timestamp_seconds" =>
            {
                Some(**gauge)
            }
            _ => None,
        })
    }

    #[test]
    fn loads_a_matching_pair() {
        let certificate_reloader =
            CertificateReloader::load(settings("localhost-a.crt", "localhost-a.key")).unwrap();

        assert_eq!(
            served(&certificate_reloader),
            fixture_certificate("localhost-a.crt")
        );
    }

    #[test]
    fn rejects_a_key_that_isnt_the_certificates() {
        let err =
            CertificateReloader::load(settings("localhost-a.crt", "localhost-b.key")).unwrap_err();

        assert!(matches!(err, ServerError::UnusableKey { .. }));
    }

    #[test]
    fn rejects_missing_files_by_path() {
        let missing = fixture("missing.pem");

        let err =
            CertificateReloader::load(settings("missing.pem", "localhost-a.key")).unwrap_err();
        assert!(matches!(err, ServerError::ReadCertificate { ref path, .. } if *path == missing));

        let err =
            CertificateReloader::load(settings("localhost-a.crt", "missing.pem")).unwrap_err();
        assert!(matches!(err, ServerError::ReadPrivateKey { ref path, .. } if *path == missing));
    }

    #[test]
    fn rejects_the_files_swapped() {
        let err =
            CertificateReloader::load(settings("localhost-a.key", "localhost-a.key")).unwrap_err();
        assert!(matches!(err, ServerError::NoCertificate { .. }));

        let err =
            CertificateReloader::load(settings("localhost-a.crt", "localhost-a.crt")).unwrap_err();
        assert!(matches!(err, ServerError::ParsePrivateKey { .. }));
    }

    #[test]
    fn unchanged_files_reload_nothing() {
        let scratch_dir = ScratchDir::new("unchanged");
        scratch_dir.install("localhost-a.crt", "localhost-a.key");
        let mut certificate_reloader = CertificateReloader::load(scratch_dir.settings()).unwrap();

        let recorded = reload_recorded(&mut certificate_reloader);

        assert_eq!(reloads(&recorded, "ok"), 0);
        assert_eq!(reloads(&recorded, "error"), 0);
        assert_eq!(loaded_timestamp(&recorded), None);
    }

    #[test]
    fn a_renewed_pair_is_served_next() {
        let scratch_dir = ScratchDir::new("renewed");
        scratch_dir.install("localhost-a.crt", "localhost-a.key");
        let mut certificate_reloader = CertificateReloader::load(scratch_dir.settings()).unwrap();

        scratch_dir.install("localhost-b.crt", "localhost-b.key");
        let recorded = reload_recorded(&mut certificate_reloader);

        assert_eq!(
            served(&certificate_reloader),
            fixture_certificate("localhost-b.crt")
        );
        assert_eq!(reloads(&recorded, "ok"), 1);
        assert!(loaded_timestamp(&recorded).is_some_and(|timestamp| timestamp > 0.0));
    }

    /// The order a renewal writes in: the certificate, then its key.
    #[test]
    fn a_half_written_renewal_keeps_the_old_pair_until_complete() {
        let scratch_dir = ScratchDir::new("half-written");
        scratch_dir.install("localhost-a.crt", "localhost-a.key");
        let mut certificate_reloader = CertificateReloader::load(scratch_dir.settings()).unwrap();

        scratch_dir.install("localhost-b.crt", "localhost-a.key");
        let recorded = reload_recorded(&mut certificate_reloader);
        assert_eq!(
            served(&certificate_reloader),
            fixture_certificate("localhost-a.crt")
        );
        assert_eq!(reloads(&recorded, "error"), 1);

        let recorded = reload_recorded(&mut certificate_reloader);
        assert_eq!(reloads(&recorded, "error"), 0, "retried with nothing new");

        scratch_dir.install("localhost-b.crt", "localhost-b.key");
        let recorded = reload_recorded(&mut certificate_reloader);
        assert_eq!(
            served(&certificate_reloader),
            fixture_certificate("localhost-b.crt")
        );
        assert_eq!(reloads(&recorded, "ok"), 1);
    }

    #[test]
    fn unreadable_files_keep_the_certificate_in_use() {
        let scratch_dir = ScratchDir::new("unreadable");
        scratch_dir.install("localhost-a.crt", "localhost-a.key");
        let mut certificate_reloader = CertificateReloader::load(scratch_dir.settings()).unwrap();

        fs::remove_file(scratch_dir.settings().private_key).unwrap();
        let recorded = reload_recorded(&mut certificate_reloader);

        assert_eq!(
            served(&certificate_reloader),
            fixture_certificate("localhost-a.crt")
        );
        assert_eq!(reloads(&recorded, "error"), 1);
    }
}
