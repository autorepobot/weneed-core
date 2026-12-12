// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Synthetic TLS files and a real TLS1.3 REALITY observation target.
use super::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) const TLS_NAME: &str = "grpc-core.example.test";
pub(super) const REALITY_NAME: &str = "www.microsoft.com";
pub(super) const REALITY_SECRET: [u8; 32] = [0x41; 32];
pub(super) const MLDSA_SEED: [u8; 32] = [0x29; 32];
pub(super) const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_KEY: &[u8] =
    include_bytes!("../../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");

pub(super) fn base64(bytes: &[u8], url: bool) -> String {
    let alphabet = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut output = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(alphabet[usize::from(a >> 2)]));
        output.push(char::from(alphabet[usize::from((a & 3) << 4 | b >> 4)]));
        if chunk.len() > 1 {
            output.push(char::from(alphabet[usize::from((b & 15) << 2 | c >> 6)]));
        } else if !url {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(char::from(alphabet[usize::from(c & 63)]));
        } else if !url {
            output.push('=');
        }
    }
    output
}

pub(super) struct Certificates {
    directory: PathBuf,
    pub certificate: String,
    pub key: String,
}

impl Certificates {
    pub fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let directory = std::env::temp_dir().join(format!(
            "weneed-grpc-core-material-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir(&directory).unwrap();
        let generated = rcgen::generate_simple_self_signed(vec![TLS_NAME.to_owned()]).unwrap();
        let certificate = directory.join("certificate.pem");
        let key = directory.join("key.pem");
        let cert_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64(generated.cert.der(), false)
        );
        let key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64(&generated.signing_key.serialize_der(), false)
        );
        std::fs::write(&certificate, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        Self {
            directory,
            certificate: certificate.to_string_lossy().into_owned(),
            key: key.to_string_lossy().into_owned(),
        }
    }
}

impl Drop for Certificates {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!(
                "gRPC synthetic failure materials retained at {}",
                self.directory.display()
            );
            return;
        }
        for path in [&self.certificate, &self.key] {
            assert_eq!(Path::new(path).parent(), Some(self.directory.as_path()));
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir(&self.directory);
    }
}

pub(super) struct Observation {
    pub address: SocketAddr,
    stop: Arc<AtomicBool>,
    active: Arc<Mutex<Option<TcpStream>>>,
    owner: Option<JoinHandle<()>>,
}

impl Observation {
    pub fn new() -> Self {
        Self::with_capacity(false)
    }

    pub fn with_capacity(large: bool) -> Self {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let (certificate, key) = if large {
            // The qualified REALITY ML-DSA fixtures use a similarly large,
            // incompressible original TLS flight so its signature can fit.
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut parameters =
                rcgen::CertificateParams::new(vec![REALITY_NAME.to_owned()]).unwrap();
            let mut state = 0x9e37_79b9_7f4a_7c15_u64;
            let padding = (0..32 * 1024)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state.to_le_bytes()[0]
                })
                .collect();
            parameters
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 55_555, 1],
                    padding,
                ));
            let certificate = parameters.self_signed(&key).unwrap();
            (certificate.der().to_vec(), key.serialize_der())
        } else {
            (ORDINARY_LEAF.to_vec(), ORDINARY_KEY.to_vec())
        };
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(certificate)],
                PrivatePkcs8KeyDer::from(key).into(),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let config = Arc::new(config);
        let listener = reservation();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Mutex::new(None));
        let thread_stop = Arc::clone(&stop);
        let thread_active = Arc::clone(&active);
        let owner = thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                let (mut socket, _) = match listener.accept() {
                    Ok(socket) => socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("REALITY observation accept: {error}"),
                };
                bounded(&socket);
                *thread_active.lock().unwrap() = Some(socket.try_clone().unwrap());
                let mut connection = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                // REALITY needs the original first server flight, not an
                // invented certificate or an insecure client verifier.
                while !connection.wants_write() {
                    match connection.read_tls(&mut socket) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if connection.process_new_packets().is_err() {
                                break;
                            }
                        }
                    }
                }
                while connection.wants_write() {
                    if connection.write_tls(&mut socket).is_err() {
                        break;
                    }
                }
                let _ = socket.flush();
                let mut scratch = [0; 1024];
                while matches!(socket.read(&mut scratch), Ok(count) if count > 0) {}
                *thread_active.lock().unwrap() = None;
            }
        });
        Self {
            address,
            stop,
            active,
            owner: Some(owner),
        }
    }
}

impl Drop for Observation {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(socket) = self.active.lock().unwrap().as_ref() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(owner) = self.owner.take() {
            owner.join().unwrap();
        }
        assert!(TcpListener::bind(self.address).is_ok());
    }
}
