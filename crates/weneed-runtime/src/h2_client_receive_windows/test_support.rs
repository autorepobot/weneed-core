// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared raw HTTP/2 first-flight wire inspector and in-memory TLS fixture
//! used by runtime HTTP/2 client receive-window regression tests.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::reality_async::RustlsAsyncStream;

pub(crate) const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub(crate) const H2_FRAME_DATA: u8 = 0x00;
pub(crate) const H2_FRAME_HEADERS: u8 = 0x01;
pub(crate) const H2_FRAME_SETTINGS: u8 = 0x04;
pub(crate) const H2_FRAME_WINDOW_UPDATE: u8 = 0x08;
pub(crate) const H2_FLAG_END_STREAM: u8 = 0x01;
pub(crate) const H2_FLAG_SETTINGS_ACK: u8 = 0x01;
pub(crate) const H2_FLAG_END_HEADERS: u8 = 0x04;
pub(crate) const H2_SETTING_ENABLE_PUSH: u16 = 0x0002;
pub(crate) const H2_SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x0003;
pub(crate) const H2_SETTING_INITIAL_WINDOW_SIZE: u16 = 0x0004;
pub(crate) const H2_SETTING_MAX_HEADER_LIST_SIZE: u16 = 0x0006;
pub(crate) const H2_THIRTY_ONE_BIT_MASK: u32 = 0x7fff_ffff;
pub(crate) const HPACK_INDEXED_STATUS_200: u8 = 0x88;
pub(crate) const RFC9113_DEFAULT_WINDOW_BYTES: u32 = 65_535;
pub(crate) const WIRE_TEST_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) struct FirstFlightWireCapture {
    pub(crate) first_frame_kind: u8,
    pub(crate) settings: BTreeMap<u16, u32>,
    pub(crate) connection_window_increment: u32,
    pub(crate) request_stream_id: u32,
}

pub(crate) fn build_in_memory_h2_tls_fixture(
    ca_common_name: &str,
    san_entry: &str,
    alpn_protocols: Vec<Vec<u8>>,
) -> (String, Arc<rustls::ServerConfig>) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("construct CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = date_time_ymd(2020, 1, 1);
    ca_params.not_after = date_time_ymd(2050, 1, 1);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, ca_common_name);
    let ca_key = KeyPair::generate().expect("generate CA key");
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("self-sign CA");
    let ca_pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        Base64::encode_string(issuer.der().as_ref())
    );

    let mut leaf_params =
        CertificateParams::new(vec![san_entry.to_owned()]).expect("construct leaf params");
    leaf_params.not_before = date_time_ymd(2020, 1, 1);
    leaf_params.not_after = date_time_ymd(2050, 1, 1);
    let leaf_key = KeyPair::generate().expect("generate leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf certificate");
    let leaf_der: CertificateDer<'static> = leaf_cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("default TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], key_der)
        .expect("configure server certificate");
    server_cfg.alpn_protocols = alpn_protocols;
    (ca_pem, Arc::new(server_cfg))
}

async fn read_raw_h2_frame<S>(io: &mut S) -> io::Result<(u8, u8, u32, Vec<u8>)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut header = [0_u8; 9];
    io.read_exact(&mut header).await?;
    let len_u32 = u32::from_be_bytes([0, header[0], header[1], header[2]]);
    let payload_len = usize::try_from(len_u32)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    let frame_type = header[3];
    let flags = header[4];
    let stream_id = u32::from_be_bytes([header[5], header[6], header[7], header[8]])
        & H2_THIRTY_ONE_BIT_MASK;
    let mut payload = vec![0_u8; payload_len];
    io.read_exact(&mut payload).await?;
    Ok((frame_type, flags, stream_id, payload))
}

fn encode_raw_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len_u32 = u32::try_from(payload.len()).expect("frame payload fits 24-bit length");
    let len_be = len_u32.to_be_bytes();
    assert_eq!(len_be[0], 0, "HTTP/2 frame payload exceeds 24-bit limit");
    let sid_be = (stream_id & H2_THIRTY_ONE_BIT_MASK).to_be_bytes();
    let mut buf = Vec::with_capacity(9 + payload.len());
    buf.extend_from_slice(&len_be[1..4]);
    buf.push(frame_type);
    buf.push(flags);
    buf.extend_from_slice(&sid_be);
    buf.extend_from_slice(payload);
    buf
}

fn parse_settings_frame(payload: &[u8]) -> BTreeMap<u16, u32> {
    let (entries, remainder) = payload.as_chunks::<6>();
    assert!(
        remainder.is_empty(),
        "HTTP/2 SETTINGS payload must be a multiple of 6 octets"
    );
    let mut settings = BTreeMap::new();
    for &[id_hi, id_lo, v0, v1, v2, v3] in entries {
        settings.insert(
            u16::from_be_bytes([id_hi, id_lo]),
            u32::from_be_bytes([v0, v1, v2, v3]),
        );
    }
    settings
}

pub(crate) async fn serve_raw_h2_first_flight_inspector(
    listener: tokio::net::TcpListener,
    server_tls: Arc<rustls::ServerConfig>,
    response_body: &'static [u8],
    client_done_rx: oneshot::Receiver<()>,
) -> FirstFlightWireCapture {
    let (tcp, _) = listener.accept().await.expect("accept loopback TCP client");
    let server_conn =
        rustls::ServerConnection::new(server_tls).expect("initialize server TLS connection");
    let mut tls = RustlsAsyncStream::from_server(tcp, server_conn);
    tls.complete_server_handshake()
        .await
        .expect("complete server TLS handshake");

    let mut preface = [0_u8; 24];
    tls.read_exact(&mut preface)
        .await
        .expect("read HTTP/2 client connection preface");
    assert_eq!(&preface, H2_CLIENT_PREFACE);

    let mut first_frame_kind = None;
    let mut settings = None;
    let mut connection_window_increment = None;
    let mut request_stream_id = None;

    for _ in 0..8 {
        let (kind, flags, stream_id, payload) = read_raw_h2_frame(&mut tls)
            .await
            .expect("read client first-flight HTTP/2 frame");
        if first_frame_kind.is_none() {
            first_frame_kind = Some(kind);
        }
        match kind {
            H2_FRAME_SETTINGS if (flags & H2_FLAG_SETTINGS_ACK) == 0 => {
                assert_eq!(stream_id, 0, "SETTINGS frame must target Stream 0");
                settings = Some(parse_settings_frame(&payload));
            }
            H2_FRAME_WINDOW_UPDATE if stream_id == 0 => {
                assert_eq!(flags, 0, "Stream 0 WINDOW_UPDATE flags must be zero");
                assert_eq!(payload.len(), 4, "WINDOW_UPDATE payload must be 4 octets");
                let incr = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    & H2_THIRTY_ONE_BIT_MASK;
                connection_window_increment = Some(incr);
            }
            H2_FRAME_HEADERS => {
                request_stream_id = Some(stream_id);
            }
            _ => {}
        }
        if settings.is_some()
            && connection_window_increment.is_some()
            && request_stream_id.is_some()
        {
            break;
        }
    }

    let response_stream_id =
        request_stream_id.expect("observed client request HEADERS in first flight");
    let mut reply = Vec::new();
    reply.extend_from_slice(&encode_raw_h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]));
    reply.extend_from_slice(&encode_raw_h2_frame(
        H2_FRAME_SETTINGS,
        H2_FLAG_SETTINGS_ACK,
        0,
        &[],
    ));
    reply.extend_from_slice(&encode_raw_h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_HEADERS,
        response_stream_id,
        &[HPACK_INDEXED_STATUS_200],
    ));
    reply.extend_from_slice(&encode_raw_h2_frame(
        H2_FRAME_DATA,
        H2_FLAG_END_STREAM,
        response_stream_id,
        response_body,
    ));
    tls.write_all(&reply)
        .await
        .expect("write raw HTTP/2 response frames");
    tls.flush()
        .await
        .expect("flush raw HTTP/2 response frames");

    client_done_rx
        .await
        .expect("await client completion before closing TLS peer");

    FirstFlightWireCapture {
        first_frame_kind: first_frame_kind.expect("captured at least one client frame"),
        settings: settings.expect("captured client initial SETTINGS frame"),
        connection_window_increment: connection_window_increment
            .expect("captured client Stream 0 WINDOW_UPDATE frame"),
        request_stream_id: response_stream_id,
    }
}
