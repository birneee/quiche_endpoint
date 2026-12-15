#![warn(unused_crate_dependencies)]
#![warn(unused_extern_crates)]

#[cfg(test)]
mod benches {
    // this tells unused_crate_dependencies the crates are used
    use criterion as _;
    use pprof as _;
}

pub use quiche;

mod endpoint;
mod endpoint_config;
mod error;
mod packet_queue;
mod server_config;
mod conn;
#[doc(hidden)]
pub mod test_utils;
mod tests;

pub use endpoint::Endpoint;
pub use endpoint_config::EndpointConfig;
pub use error::Error;
pub use error::Result;
/// reexport dependency
pub use server_config::ServerConfig;

pub use crate::conn::{Conn, PendingProbe};
use log::{error, info};
use quiche::{Connection, ConnectionId};
use ring::rand::SecureRandom;
use rustc_hash::FxHashMap;
use slab::Slab;
use std::mem::MaybeUninit;
use std::time::{Duration, Instant};

pub const MAX_UDP_PAYLOAD: usize = 65507;
pub const INSTANT_ZERO: Instant = unsafe { MaybeUninit::zeroed().assume_init() };
pub const INSTANT_MAX: Instant = unsafe{ 
    let mut u = MaybeUninit::<Instant>::uninit();
    u.as_mut_ptr().write_bytes(1u8, 1);
    u.assume_init()
};

/// An internal unique identifier for the QUIC connection
pub type ClientId = usize;

pub type ConnMap<TConnAppData> = Slab<Conn<TConnAppData>>;

pub type ClientIdMap = FxHashMap<ConnectionId<'static>, ClientId>;

/// Number of PATH_CHALLENGEs sent for a path before giving up.
pub const MAX_PATH_PROBE_ATTEMPTS: u32 = 5;

/// Lower bound for the time between two PATH_CHALLENGEs of a path.
pub(crate) const MIN_PROBE_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Time to wait for a PATH_RESPONSE before sending another PATH_CHALLENGE.
/// The probed path has no RTT sample yet, so this uses the smallest RTT of all
/// paths.
fn probe_retry_interval(conn: &Connection) -> Duration {
    let rtt = conn.path_stats().map(|p| p.rtt).min().unwrap_or_default();
    (rtt * 2).max(MIN_PROBE_RETRY_INTERVAL)
}

/// Handle path events.
/// return true if migrated.
fn handle_path_events(
    conn: &mut Connection,
    pending_probes: &mut Vec<PendingProbe>,
    now: Instant,
) -> bool {
    let mut migrated = false;
    while let Some(qe) = conn.path_event_next() {
        match qe {
            quiche::PathEvent::New(local_addr, peer_addr) => {
                if !conn.is_server() {
                    unreachable!()
                }
                info!(
                    "{} Seen new path ({}, {})",
                    conn.trace_id(),
                    local_addr,
                    peer_addr,
                );

                // Directly probe the new path.
                conn
                    .probe_path(local_addr, peer_addr)
                    .map_err(|e| error!("cannot probe: {}", e))
                    .ok();
                pending_probes.retain(|p| !p.is_for(local_addr, peer_addr));
                pending_probes.push(PendingProbe {
                    local_addr,
                    peer_addr,
                    attempts: 1,
                    next_attempt: now + probe_retry_interval(conn),
                });
            }

            quiche::PathEvent::Validated(local_addr, peer_addr) => {
                info!(
                    "{} Path ({}, {}) is now validated",
                    conn.trace_id(),
                    local_addr,
                    peer_addr,
                );
                pending_probes.retain(|p| !p.is_for(local_addr, peer_addr));
                //TODO check if this is a good default
                if !conn.is_server() {
                    conn.migrate(local_addr, peer_addr).unwrap();
                    migrated = true;
                }
            }

            quiche::PathEvent::FailedValidation(local_addr, peer_addr) => {
                info!(
                    "{} Path ({}, {}) failed validation",
                    conn.trace_id(),
                    local_addr,
                    peer_addr,
                );
                // quiche gave up, retry right away while attempts remain
                if let Some(i) = pending_probes
                    .iter()
                    .position(|p| p.is_for(local_addr, peer_addr))
                {
                    if pending_probes[i].attempts >= MAX_PATH_PROBE_ATTEMPTS {
                        pending_probes.swap_remove(i);
                    } else {
                        pending_probes[i].next_attempt = now;
                    }
                }
            }

            quiche::PathEvent::Closed(local_addr, peer_addr) => {
                pending_probes.retain(|p| !p.is_for(local_addr, peer_addr));
                info!(
                    "{} Path ({}, {}) is now closed and unusable",
                    conn.trace_id(),
                    local_addr,
                    peer_addr,
                );
            }

            quiche::PathEvent::ReusedSourceConnectionId(cid_seq, old, new) => {
                info!(
                    "{} Peer reused cid seq {} (initially {:?}) on {:?}",
                    conn.trace_id(),
                    cid_seq,
                    old,
                    new,
                );
            }

            quiche::PathEvent::PeerMigrated(local_addr, peer_addr) => {
                if !conn.is_server() {
                    unreachable!();
                }
                info!(
                    "{} Connection migrated to ({}, {})",
                    conn.trace_id(),
                    local_addr,
                    peer_addr,
                );
            }
            quiche::PathEvent::PmtuUpdated { local, peer, pmtu } => {
                info!("{} PMTU of ({}, {}) is {}", conn.trace_id(), local, peer, pmtu);
            }
            event => {
                info!("{} Unhandled path event {:?}", conn.trace_id(), event);
            }
        }
    }
    migrated
}

/// Generate a new pair of Source Connection ID and reset token.
/// TODO support different length
pub fn generate_cid_and_reset_token<T: SecureRandom>(
    rng: &T,
) -> (quiche::ConnectionId<'static>, u128) {
    let mut scid = [0; quiche::MAX_CONN_ID_LEN];
    rng.fill(&mut scid).unwrap();
    let scid = scid.to_vec().into();
    let mut reset_token = [0; 16];
    rng.fill(&mut reset_token).unwrap();
    let reset_token = u128::from_be_bytes(reset_token);
    (scid, reset_token)
}

/// Enable qlog if QLOGDIR environment variable is set.
#[cfg(feature = "qlog")]
pub fn default_setup_qlog<TAppData>(conn: &mut Connection, role: &str, scid: &ConnectionId, _app_data: &TAppData) {
    if let Some(dir) = std::env::var_os("QLOGDIR") {
        let id = format!("{:?}", scid);
        let writer = make_qlog_writer(&dir, role, &id);

        conn.set_qlog(
            std::boxed::Box::new(writer),
            format!("quiche-{} qlog", role),
            format!("quiche-{} qlog id={}", role, id),
        );
    }
}

/// Makes a buffered writer for a qlog.
pub fn make_qlog_writer(
    dir: &std::ffi::OsStr, role: &str, id: &str,
) -> std::io::BufWriter<std::fs::File> {
    let mut path = std::path::PathBuf::from(dir);
    let filename = format!("{role}-{id}.sqlog");
    path.push(filename);

    match std::fs::File::create(&path) {
        Ok(f) => std::io::BufWriter::new(f),

        Err(e) => panic!(
            "Error creating qlog file attempted path was {:?}: {}",
            path, e
        ),
    }
}
