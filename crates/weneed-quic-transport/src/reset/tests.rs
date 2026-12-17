// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn stateless_reset_filter_drops_only_matching_reset_packets() {
    #[derive(Debug)]
    struct DummySock {
        sent: Mutex<Vec<Vec<u8>>>,
    }
    impl AsyncUdpSocket for DummySock {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            unreachable!()
        }
        fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
            self.sent
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(transmit.contents.to_vec());
            Ok(())
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _bufs: &mut [IoSliceMut<'_>],
            _meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("127.0.0.1:0".parse().unwrap())
        }
    }

    let dummy = Arc::new(DummySock {
        sent: Mutex::new(Vec::new()),
    });
    let (_, key) = prepare_endpoint_config(true).unwrap();
    let key = key.unwrap();
    let filter = StatelessResetFilterSocket::new(dummy.clone(), Arc::clone(&key));

    let dst_cid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mut incoming_short = vec![0x40];
    incoming_short.extend_from_slice(&dst_cid);
    incoming_short.extend_from_slice(&[0xaa; 16]);
    filter.record_incoming(&incoming_short);

    let token = key.reset_token_for(&dst_cid);
    let mut reset_pkt = vec![0x41; 16];
    reset_pkt.extend_from_slice(&token);
    let dst: SocketAddr = "127.0.0.1:443".parse().unwrap();
    filter
        .try_send(&Transmit {
            destination: dst,
            ecn: None,
            contents: &reset_pkt,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
    assert!(dummy.sent.lock().unwrap().is_empty(), "reset packet must be dropped");

    let mut data_pkt = vec![0x41; 32];
    data_pkt[31] ^= 0xff;
    filter
        .try_send(&Transmit {
            destination: dst,
            ecn: None,
            contents: &data_pkt,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
    assert_eq!(dummy.sent.lock().unwrap().len(), 1);
}
