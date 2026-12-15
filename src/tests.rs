#[cfg(test)]
mod tests {
    use crate::quiche::{Header, SendInfo, Type};
    use crate::endpoint::RecvResult;
    use crate::test_utils::{to_recv_info, Pipe};
    use crate::{ClientId, PendingProbe, ServerConfig, MAX_PATH_PROBE_ATTEMPTS, MIN_PROBE_RETRY_INTERVAL};
    use std::net::SocketAddr;
    use std::time::Duration;

    const NEW_CLIENT_ADDR: &str = "127.0.0.1:8001";

    /// Delivers one client packet to the server from another source address,
    /// like a NAT rebinding does.
    fn migrate_client_to(p: &mut Pipe, cid: ClientId, new_from: SocketAddr) -> Vec<RecvResult> {
        p.client.stream_send(cid, 0, b"x", false).unwrap();
        let mut buf = [0u8; 1 << 16];
        let mut pkt = None;
        p.client.send_all(&mut buf, |b, i, s| {
            if pkt.is_none() {
                pkt = Some((b.to_vec(), *i, s));
            }
            Ok(b.len())
        });
        let (mut data, send_info, segment_size) = pkt.expect("client produced no packet");
        let mut info = to_recv_info(send_info);
        info.from = new_from;
        p.server
            .recv_pkts(data.as_mut_slice(), segment_size, info)
            .into_iter()
            .map(|r| r.unwrap())
            .collect()
    }

    /// A connected pipe, whose server has seen the client on `NEW_CLIENT_ADDR`.
    fn pipe_with_migrated_client(config_server: Option<fn(&mut ServerConfig)>) -> (Pipe, ClientId, Vec<RecvResult>) {
        let _ = env_logger::try_init();
        let mut p = Pipe::with(config_server);
        let cid = p.connect();
        p.handshake_all().unwrap();
        p.advance();
        let results = migrate_client_to(&mut p, cid, NEW_CLIENT_ADDR.parse().unwrap());
        (p, cid, results)
    }

    fn pending_probes(p: &Pipe, cid: ClientId) -> &[PendingProbe] {
        &p.server.conn(cid).unwrap().pending_probes
    }

    #[test]
    fn version_negotiation() {
        struct SendRes {
            data: Vec<u8>,
            send_info: SendInfo,
            segment_size: usize,
        }
        let _ = env_logger::try_init();
        let mut p = Pipe::new();
        let _ = p.connect();
        let mut buf = [0u8; 1 << 16];
        let mut send_res = None;
        p.client.send_all(&mut buf, |b, i, s| {
            assert!(send_res.is_none());
            send_res = Some(SendRes {
                data: b.to_vec(),
                segment_size: s,
                send_info: *i,
            });
           Ok(b.len())
        });
        let mut send_res = send_res.unwrap();
        assert_eq!(send_res.data.len(), 1200);
        // modify version byte
        send_res.data[1] = 0x73;
        for r in p.server.recv_pkts(send_res.data.as_mut_slice(), send_res.segment_size, to_recv_info(send_res.send_info)) {
            assert!(r.is_ok());
            assert_eq!(r.unwrap(), RecvResult::VersionNegotiation);
        }
        let mut send_res = None;
        p.server.send_all(&mut buf, |b, i, s| {
            assert!(send_res.is_none());
            send_res = Some(SendRes {
                data: b.to_vec(),
                segment_size: s,
                send_info: *i,
            });
            Ok(b.len())
        });
        let mut send_res = send_res.unwrap();
        let h = Header::from_slice(send_res.data.as_mut_slice(), 20).unwrap();
        assert_eq!(h.ty, Type::VersionNegotiation);
    }

    #[test]
    fn handshake() {
        let _ = env_logger::try_init();
        let mut p = Pipe::new();
        let cid = p.connect();
        p.handshake_all().unwrap();
        assert!(p.client.conn(cid).unwrap().conn.is_established());
        assert!(p.server.conn(cid).unwrap().conn.is_established());
    }

    #[test]
    fn stream() {
        let _ = env_logger::try_init();
        const MESSAGE: &[u8] = b"hello";
        const STREAM_ID: u64 = 0;
        let mut p = Pipe::new();
        let cid = p.connect();
        p.handshake_all().unwrap();
        let client_conn = p.client.conn_mut(cid).unwrap();
        client_conn.conn.stream_send(STREAM_ID, MESSAGE, true).unwrap();
        p.advance();
        let mut buf = [0u8; 1 << 10];
        let server_conn = p.server.conn_mut(cid).unwrap();
        let (n, fin) = server_conn.conn.stream_recv(STREAM_ID, &mut buf).unwrap();
        assert_eq!(MESSAGE, &buf[..n]);
        assert_eq!(fin, true);
    }

    #[test]
    fn collect_carbage() {
        let _ = env_logger::try_init();
        let mut p = Pipe::new();
        let cid = p.connect();
        assert_eq!(p.client.num_conns(), 1);
        p.client.conn_mut(cid).unwrap().conn.close(true, 0, b"some reason").unwrap();
        assert_eq!(p.client.num_conns(), 1);
        p.client.collect_garbage(None);
        assert_eq!(p.client.num_conns(), 0);
    }

    /// Exchanges packets like `Pipe::advance`, with the client behind a NAT
    /// that rebound to `new_from`.
    fn advance_translated(p: &mut Pipe, new_from: SocketAddr, client_local: SocketAddr) {
        let mut buf = [0u8; 1 << 16];
        for _ in 0..8 {
            let mut pkts: Vec<(Vec<u8>, SendInfo, usize)> = Vec::new();
            p.server.send_all(&mut buf, |b, i, s| {
                pkts.push((b.to_vec(), *i, s));
                Ok(b.len())
            });
            for (mut data, si, seg) in pkts {
                let mut info = to_recv_info(si);
                if info.to == new_from {
                    info.to = client_local;
                }
                for r in p.client.recv_pkts(data.as_mut_slice(), seg, info) {
                    r.unwrap();
                }
            }
            let mut pkts: Vec<(Vec<u8>, SendInfo, usize)> = Vec::new();
            p.client.send_all(&mut buf, |b, i, s| {
                pkts.push((b.to_vec(), *i, s));
                Ok(b.len())
            });
            if pkts.is_empty() {
                break;
            }
            for (mut data, si, seg) in pkts {
                let mut info = to_recv_info(si);
                info.from = new_from;
                for r in p.server.recv_pkts(data.as_mut_slice(), seg, info) {
                    r.unwrap();
                }
            }
        }
    }

    /// Nothing is delivered to the client, so no PATH_RESPONSE arrives.
    #[test]
    fn path_probe_is_retried_until_given_up() {
        let (mut p, cid, _) = pipe_with_migrated_client(None);

        let probes = pending_probes(&p, cid);
        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].attempts, 1);
        assert_eq!(probes[0].peer_addr, NEW_CLIENT_ADDR.parse().unwrap());

        for attempts in 2..=MAX_PATH_PROBE_ATTEMPTS {
            let deadline = pending_probes(&p, cid)[0].next_attempt;

            p.server.retry_path_probes(deadline - Duration::from_nanos(1));
            assert_eq!(pending_probes(&p, cid)[0].attempts, attempts - 1);

            p.server.retry_path_probes(deadline);
            assert_eq!(pending_probes(&p, cid)[0].attempts, attempts);
        }

        let deadline = pending_probes(&p, cid)[0].next_attempt;
        p.server.retry_path_probes(deadline);
        assert!(pending_probes(&p, cid).is_empty());
    }

    #[test]
    fn timeout_includes_path_probe_deadline() {
        let (p, cid, _) = pipe_with_migrated_client(None);

        let deadline = pending_probes(&p, cid)[0].next_attempt;
        let before_deadline = deadline - MIN_PROBE_RETRY_INTERVAL / 2;

        assert!(p.server.timeout_at(before_deadline).unwrap() <= deadline - before_deadline);
        assert_eq!(p.server.timeout_at(deadline), Some(Duration::ZERO));
    }

    #[test]
    fn path_probe_is_cleared_once_validated() {
        let (mut p, cid, _) = pipe_with_migrated_client(None);
        assert_eq!(pending_probes(&p, cid).len(), 1);

        advance_translated(&mut p, NEW_CLIENT_ADDR.parse().unwrap(), "127.0.0.1:8000".parse().unwrap());
        assert!(pending_probes(&p, cid).is_empty());
    }

    #[test]
    fn drop_new_paths() {
        let (p, cid, results) = pipe_with_migrated_client(Some(|c| c.drop_new_paths = true));

        assert!(matches!(results[..], [RecvResult::DroppedNewPath(_)]));
        let conn = &p.server.conn(cid).unwrap().conn;
        assert_eq!(conn.path_stats().count(), 1, "new path created");
        assert!(pending_probes(&p, cid).is_empty(), "new path probed");
    }

    /// After the socket blocked, `send_all` first sends the burst it blocked on,
    /// then resumes at the connection that blocked. Connections before it must
    /// still get served.
    #[test]
    fn send_all_serves_connections_before_the_blocked_one() {
        let _ = env_logger::try_init();
        let mut p = Pipe::new();
        let first = p.connect();
        let second = p.connect();
        p.handshake_all().unwrap();
        p.advance();
        let mut buf = [0u8; 1 << 16];

        // The socket blocks on the second connection.
        p.client.stream_send(first, 0, b"a", false).unwrap();
        p.client.stream_send(second, 0, b"a", false).unwrap();
        let mut sends = 0;
        p.client.send_all(&mut buf, |b, _, _| {
            sends += 1;
            if sends == 2 {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            Ok(b.len())
        });
        assert_eq!(sends, 2);

        // The blocked burst goes first, then the second connection has nothing
        // left, the first has new data.
        p.client.stream_send(first, 0, b"b", false).unwrap();
        let mut sends = 0;
        p.client.send_all(&mut buf, |b, _, _| {
            sends += 1;
            Ok(b.len())
        });
        assert_eq!(sends, 1);
        assert!(p.client.has_pending_sends());

        p.client.send_all(&mut buf, |b, _, _| {
            sends += 1;
            Ok(b.len())
        });
        assert_eq!(sends, 2);
    }

    /// The packets of a burst after the socket blocked are sent first by the next call, as they were.
    #[test]
    fn the_rest_of_a_burst_the_socket_blocked_on_is_sent_next() {
        let mut p = Pipe::new();
        let cid = p.connect();
        p.handshake_all().unwrap();
        p.advance();
        let mut buf = [0u8; 1 << 16];
        p.client.stream_send(cid, 0, &[1; 5000], false).unwrap();
        let mut burst = Vec::new();
        p.client.send_all(&mut buf, |b, _, segment_size| {
            burst = b.to_vec();
            Ok(segment_size)
        });
        assert!(burst.len() > 1500, "a burst of several packets");
        assert!(p.client.has_pending_sends());

        let mut sent = Vec::new();
        p.client.send_all(&mut buf, |b, _, _| {
            sent.push(b.to_vec());
            Ok(b.len())
        });
        let segment_size = burst.len() - sent[0].len();
        assert_eq!(sent[0], burst[segment_size..]);
    }

    /// Another error than a blocked socket drops the burst, QUIC sends its frames again once they are lost.
    #[test]
    fn a_send_error_drops_the_burst() {
        let mut p = Pipe::new();
        let cid = p.connect();
        p.handshake_all().unwrap();
        p.advance();
        let mut buf = [0u8; 1 << 16];
        p.client.stream_send(cid, 0, b"a", false).unwrap();
        p.client.send_all(&mut buf, |_, _, _| Err(std::io::ErrorKind::ConnectionRefused.into()));
        let mut sends = 0;
        p.client.send_all(&mut buf, |b, _, _| {
            sends += 1;
            Ok(b.len())
        });
        assert_eq!(sends, 0);
    }

    #[test]
    fn pending_sends() {
        let _ = env_logger::try_init();
        let mut p = Pipe::new();
        let cid = p.connect();
        p.handshake_all().unwrap();
        p.advance();
        assert!(!p.client.has_pending_sends());
        p.client.conn(cid).unwrap();
        assert!(!p.client.has_pending_sends());
        p.client.stream_send(0, 0, b"hello", false).unwrap();
        let mut buf = [0u8; 1<<16];
        p.client.send_all(&mut buf, |b, _, _| Ok(b.len())); // this sets pending_sends because next package is shorter than max datagram size
        assert!(p.client.has_pending_sends());
        p.advance();
        assert!(!p.client.has_pending_sends());
    }
}
