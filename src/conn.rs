use crate::ClientId;
use crate::quiche::Connection;
use std::fmt;
use std::fmt::Formatter;
use std::net::SocketAddr;
use std::time::Instant;

/// A probed path that is not validated yet, see `Endpoint::retry_path_probes`.
pub struct PendingProbe {
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    /// number of PATH_CHALLENGEs sent so far
    pub attempts: u32,
    /// when to send the next PATH_CHALLENGE
    pub next_attempt: Instant,
}

impl PendingProbe {
    pub(crate) fn is_for(&self, local_addr: SocketAddr, peer_addr: SocketAddr) -> bool {
        (self.local_addr, self.peer_addr) == (local_addr, peer_addr)
    }
}

/// This wraps a `quiche::Connection` to add additional metadata.
/// tquic connections have a convenient context field for that.
pub struct Conn<TConnAppData> {
    pub client_id: ClientId,
    pub conn: Connection,
    pub app_data: TConnAppData,
    pub max_datagram_size: usize,
    pub loss_rate: f64,
    pub max_send_burst: usize,
    /// remember if early_data setup is done
    pub setup_early_data: bool,
    /// remember if established setup is done
    pub setup_established: bool,
    /// probed paths that are not validated yet
    pub pending_probes: Vec<PendingProbe>,
}

impl<TConnAppData: fmt::Debug> fmt::Debug for Conn<TConnAppData> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn")
            .field("client_id", &self.client_id)
            .field("conn", &self.conn.trace_id())
            .field("app_data", &self.app_data)
            .finish()
    }
}
