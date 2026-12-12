// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use super::*;
use crate::reality_async::direct_tests::established_tls_pair;

const RAW_REPLY: &[u8] = b"raw-reverse-must-remain-unread-by-the-writer";
const WAIT: Duration = Duration::from_secs(3);

fn transport_fixture(socket: TcpStream, client: ClientConnection) -> RealityClientStream {
    let platform = crate::PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::none().with(crate::PlatformNetworkPurpose::RealityTcp),
    );
    let connector = super::tests::connector_with_platform_and_key(
        platform,
        "7Xnyxrue9cBDZzQyNOFUhMVVRVTbOXgNUKamvGuC-jY",
    );
    let mut connection = connector
        .factory
        .lease()
        .unwrap()
        .into_connection(connector.server_name.clone())
        .unwrap();
    // This byte-adapter fixture uses real TLS1.3 keys and real socket pressure.
    // Reality identity gating is tested separately; the fixture installs the
    // state that an authenticated owner has after delivering read-Direct.
    *connection.connection_mut() = client;
    let direct = RealityDirectControl::default();
    direct.request_read();
    RealityClientStream {
        socket,
        connection,
        tls_record: TlsRecordBoundary::default(),
        direct_control: Some(direct),
        direct_write: false,
        sent_close_notify: false,
        deferred_write_error: None,
    }
}

#[test]
fn direct_sync_tls_write_backpressure_never_reads_raw_reverse_bytes() {
    let (client, mut server) = established_tls_pair();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (mut peer, _) = listener.accept().unwrap();
    socket2::SockRef::from(&socket).set_send_buffer_size(4_096).unwrap();
    socket2::SockRef::from(&peer).set_recv_buffer_size(4_096).unwrap();
    socket.set_nodelay(true).unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_write_timeout(Some(WAIT)).unwrap();
    peer.write_all(RAW_REPLY).unwrap();
    let mut stream = transport_fixture(socket, client);
    let deadline = Instant::now() + WAIT;
    let mut queued_reply = [0; RAW_REPLY.len()];
    loop {
        match stream.socket.peek(&mut queued_reply) {
            Ok(read) if read == RAW_REPLY.len() => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("raw reply was not queued: {error}"),
        }
        assert!(Instant::now() < deadline, "raw reply did not arrive");
        thread::yield_now();
    }
    assert_eq!(&queued_reply, RAW_REPLY);

    let payload = [0x41; 16 * 1_024];
    let mut acknowledged = 0;
    loop {
        assert!(Instant::now() < deadline, "socket never applied write pressure");
        assert!(acknowledged < 64 * 1_024 * 1_024, "socket pressure bound exceeded");
        match stream.write(&payload) {
            Ok(written) => {
                assert!(written > 0);
                acknowledged += written;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("TLS write processed the raw reply: {error}"),
        }
    }
    assert!(acknowledged > 0);
    assert!(stream.connection.connection().wants_write());
    assert_eq!(stream.socket.peek(&mut queued_reply).unwrap(), RAW_REPLY.len());
    assert_eq!(&queued_reply, RAW_REPLY, "TLS write must not consume any reverse bytes");

    // Reading the already-raw direction must also work while TLS output is
    // blocked. It cannot depend on flushing the opposite direction first.
    let mut reply = [0; RAW_REPLY.len()];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, RAW_REPLY);
    assert!(!stream.direct_write);
    assert!(!stream.sent_close_notify);

    // Release actual socket backpressure and verify every acknowledged TLS
    // application byte once, including the output retained after WouldBlock.
    let receiver = thread::spawn(move || {
        peer.set_read_timeout(Some(WAIT)).unwrap();
        let mut received = 0;
        let mut plaintext = [0; 16 * 1_024];
        loop {
            match server.reader().read(&mut plaintext) {
                Ok(0) => return received,
                Ok(read) => {
                    assert!(plaintext[..read].iter().all(|byte| *byte == 0x41));
                    received += read;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(server.read_tls(&mut peer).unwrap() > 0);
                    server.process_new_packets().unwrap();
                }
                Err(error) => panic!("TLS peer rejected acknowledged data: {error}"),
            }
        }
    });
    stream.socket.set_nonblocking(false).unwrap();
    stream.socket.set_write_timeout(Some(WAIT)).unwrap();
    stream.flush().unwrap();
    stream.close_write().unwrap();
    assert_eq!(receiver.join().unwrap(), acknowledged);
}

#[derive(Default)]
struct FlushFailureOnce {
    wire: Vec<u8>,
    flushes: usize,
}

impl Write for FlushFailureOnce {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.wire.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        if self.flushes == 2 {
            Err(io::Error::other("post-accept flush failure"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn direct_sync_tls_write_defers_flush_error_without_replaying_accepted_plaintext() {
    let (mut client, mut server) = established_tls_pair();
    let mut sink = FlushFailureOnce::default();
    let mut deferred = None;
    assert_eq!(write_client_tls(&mut client, &mut sink, &mut deferred, b"first").unwrap(), 5);
    let before = sink.wire.len();
    let error = write_client_tls(&mut client, &mut sink, &mut deferred, b"second").unwrap_err();
    assert_eq!(error.to_string(), "post-accept flush failure");
    assert_eq!(sink.wire.len(), before);
    assert_eq!(write_client_tls(&mut client, &mut sink, &mut deferred, b"second").unwrap(), 6);
    flush_client_tls(&mut client, &mut sink, &mut deferred).unwrap();

    let mut wire = io::Cursor::new(sink.wire);
    while wire.position() < wire.get_ref().len() as u64 {
        assert!(server.read_tls(&mut wire).unwrap() > 0);
        server.process_new_packets().unwrap();
    }
    let mut plaintext = [0; 11];
    server.reader().read_exact(&mut plaintext).unwrap();
    assert_eq!(&plaintext, b"firstsecond");
    assert_eq!(server.reader().read(&mut [0; 1]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
}
