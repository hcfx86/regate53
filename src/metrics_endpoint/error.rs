use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use metrics_exporter_prometheus::BuildError;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum MetricsEndpointError {
    #[error("failed to install the metrics recorder")]
    Recorder {
        // Shared, since the one attempt per process is reported to every caller.
        #[source]
        source: Arc<BuildError>,
    },

    #[error("failed to bind metrics listener `{addr}`")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },

    /// The last failure of a run of them; the earlier ones were logged.
    #[error("metrics listener `{addr}` stopped accepting connections")]
    Accept {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
}

pub(crate) type Result<T> = std::result::Result<T, MetricsEndpointError>;
