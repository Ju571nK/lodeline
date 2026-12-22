//! The opt-out warning for `events_require_cert_host_match: false` with mTLS
//! fires from the serve path, not from loading the config (the `enroll-token`
//! command loads it too).

use lodeline_server::config::ServerConfig;
use std::path::Path;
use std::sync::{Mutex, Once};

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct LogWriter;
impl std::io::Write for LogWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn init_logging() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(
            tracing_subscriber::fmt()
                .with_writer(|| LogWriter)
                .with_ansi(false)
                .with_max_level(tracing::Level::INFO)
                .finish(),
        );
    });
}

fn logged() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).into_owned()
}

const NEEDLE: &str = "any fleet certificate can post events for any host_id";

fn write_config(dir: &Path, mtls: bool, key: &str) -> std::path::PathBuf {
    let tls = if mtls {
        "tls_cert_path: /e/s.crt\ntls_key_path: /e/s.key\nclient_ca_path: /e/ca.pem\n"
    } else {
        ""
    };
    let p = dir.join("server.yaml");
    std::fs::write(
        &p,
        format!(
            "bind: \"127.0.0.1:8443\"\nevents_out_dir: /d/events\npolicy_bundle_path: /d/p.json\n{tls}{key}"
        ),
    )
    .unwrap();
    p
}

#[test]
fn the_opt_out_warns_when_the_serve_path_asks_and_not_when_the_config_loads() {
    init_logging();
    let dir = tempfile::tempdir().unwrap();

    let p = write_config(dir.path(), true, "events_require_cert_host_match: false\n");
    let cfg = ServerConfig::load(&p).unwrap();
    assert!(
        !logged().contains(NEEDLE),
        "loading the config must not log the opt-out warning"
    );
    cfg.warn_cert_host_match_opt_out();
    assert_eq!(logged().matches(NEEDLE).count(), 1);

    let before = logged().matches(NEEDLE).count();
    for (mtls, key) in [
        (true, ""),
        (true, "events_require_cert_host_match: true\n"),
        (false, ""),
    ] {
        let p = write_config(dir.path(), mtls, key);
        ServerConfig::load(&p)
            .unwrap()
            .warn_cert_host_match_opt_out();
    }
    assert_eq!(
        logged().matches(NEEDLE).count(),
        before,
        "no warning without the explicit opt-out on an mTLS server"
    );
}
