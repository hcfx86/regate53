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
        let path =
            std::env::temp_dir().join(format!("regate53-tls-{}-{test_name}", std::process::id()));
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
                    if key.name() == "regate53_tls_certificate_reloads_total" && has_outcome =>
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

    let err = CertificateReloader::load(settings("missing.pem", "localhost-a.key")).unwrap_err();
    assert!(matches!(err, ServerError::ReadCertificate { ref path, .. } if *path == missing));

    let err = CertificateReloader::load(settings("localhost-a.crt", "missing.pem")).unwrap_err();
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
