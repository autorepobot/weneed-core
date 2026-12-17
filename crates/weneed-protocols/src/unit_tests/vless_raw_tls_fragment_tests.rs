// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TCP record fragmentation of the shared TLS byte adapter. This is a
//! lower-layer control, not a new ordinary-TLS Core transport or Reality proof.
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

struct ThreeByteReads {
    socket: tokio::net::TcpStream,
    reads: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
}
impl AsyncRead for ThreeByteReads {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut bytes = [0; 3];
        let limit = out.remaining().min(3);
        let mut small = ReadBuf::new(&mut bytes[..limit]);
        match Pin::new(&mut this.socket).poll_read(cx, &mut small) {
            Poll::Ready(Ok(())) => {
                this.reads.fetch_add(1, Ordering::Relaxed);
                this.bytes
                    .fetch_add(small.filled().len(), Ordering::Relaxed);
                out.put_slice(small.filled());
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
impl AsyncWrite for ThreeByteReads {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().socket).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().socket).poll_shutdown(cx)
    }
}

fn configurations() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der").as_slice(),
        ))
        .unwrap();
    let client = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(
                    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der")
                        .as_slice(),
                )],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    include_bytes!(
                        "../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der"
                    )
                    .to_vec(),
                )),
            )
            .unwrap(),
    );
    (client, server)
}
#[tokio::test]
async fn shared_tls_adapter_reads_real_tcp_records_three_bytes_at_a_time() {
    use rustls::pki_types::ServerName;
    let (client, server) = configurations();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut stream =
            rustls::StreamOwned::new(rustls::ServerConnection::new(server).unwrap(), socket);
        let mut request = [0; 7];
        Read::read_exact(&mut stream, &mut request).unwrap();
        assert_eq!(&request, b"request");
        Write::write_all(&mut stream, &vec![0x72; 65536]).unwrap();
        stream.conn.send_close_notify();
        Write::flush(&mut stream).unwrap();
        stream.sock.shutdown(Shutdown::Write).unwrap();
        let mut end = [0];
        assert_eq!(Read::read(&mut stream, &mut end).unwrap(), 0);
    });
    let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut connection = rustls::ClientConnection::new(
        client,
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
    )
    .unwrap();
    while connection.is_handshaking() {
        connection.complete_io(&mut socket).unwrap();
    }
    socket.set_read_timeout(None).unwrap();
    socket.set_write_timeout(None).unwrap();
    socket.set_nonblocking(true).unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let bytes = Arc::new(AtomicUsize::new(0));
    let io = ThreeByteReads {
        socket: tokio::net::TcpStream::from_std(socket).unwrap(),
        reads: Arc::clone(&reads),
        bytes: Arc::clone(&bytes),
    };
    let mut stream = RustlsAsyncStream::new(io, connection);
    tokio::time::timeout(Duration::from_secs(5), async {
        stream.write_all(b"request").await.unwrap();
        stream.flush().await.unwrap();
        let mut body = Vec::new();
        stream.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, vec![0x72; 65536]);
        stream.shutdown().await.unwrap();
    })
    .await
    .unwrap();
    drop(stream);
    peer.join().unwrap();
    assert!(bytes.load(Ordering::Relaxed) > 65536);
    assert!(reads.load(Ordering::Relaxed) > 65536 / 3);
    eprintln!(
        "RAW_TLS_FRAGMENT|read_calls={}|ciphertext_bytes={}|read_cap=3|plaintext_bytes=65536",
        reads.load(Ordering::Relaxed),
        bytes.load(Ordering::Relaxed)
    );
}
