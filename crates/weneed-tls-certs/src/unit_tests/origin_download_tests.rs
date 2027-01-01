// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! In-memory Origin CA application exchange. The transport never opens a socket.
use super::*;
use crate::cert_manager::{
    fixtures::registry, generation::Store, prepare_cf_provider,
    workers::run_cloudflare_origin_ca_worker,
};
use crate::simple_tls::{CertAsyncStream, CertStreamFuture, CertUrlTransport};
use rustls::{ClientConfig, pki_types::ServerName};
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Instant;
use tokio::io::DuplexStream;
use weneed_config_adapter::{
    CloudflareAuthPlan, DomainPatternPlan, NativeCloudflareOriginCaPlan, RedactedSecret,
};
use weneed_routing_core::DnsResolverId;

#[path = "origin_worker_clock.rs"]
mod origin_worker_clock;

struct InMemoryOrigin {
    endpoint: Mutex<Option<DuplexStream>>,
    calls: AtomicUsize,
}

impl CertUrlTransport for InMemoryOrigin {
    fn dial_url<'a>(
        &'a self,
        url: &'a str,
        _resolver: Option<DnsResolverId>,
        _detour: Option<usize>,
        _deadline: Instant,
        _stop: &'a CancellationToken,
    ) -> CertStreamFuture<'a> {
        assert_eq!(url, "https://api.cloudflare.com/client/v4/certificates");
        assert_eq!(
            self.calls.fetch_add(1, Ordering::SeqCst),
            0,
            "unexpected second issuance"
        );
        let channel = self
            .endpoint
            .lock()
            .expect("fixture endpoint")
            .take()
            .expect("only one origin request");
        Box::pin(async move { Ok(Box::new(channel) as Box<dyn CertAsyncStream>) })
    }

    fn wrap_client_tls<'a>(
        &'a self,
        stream: Box<dyn CertAsyncStream>,
        _config: Arc<ClientConfig>,
        name: ServerName<'static>,
        _deadline: Instant,
        _stop: &'a CancellationToken,
    ) -> CertStreamFuture<'a> {
        assert_eq!(name.to_str(), "api.cloudflare.com");
        // This fixture models the application stream returned by the transport.
        Box::pin(async move { Ok(stream) })
    }
}

async fn read_request(stream: &mut DuplexStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut chunk = [0; 512];
    let start = loop {
        let n = stream.read(&mut chunk).await.expect("origin request");
        assert_ne!(n, 0, "incomplete headers");
        request.extend_from_slice(&chunk[..n]);
        assert!(request.len() <= 16_384);
        if let Some(pos) = request.windows(4).position(|x| x == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&request[..start]).expect("synthetic headers");
    assert!(head.starts_with("POST /client/v4/certificates HTTP/1.1\r\n"));
    let length: usize = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
        .expect("request length")
        .1
        .trim()
        .parse()
        .expect("length");
    assert!(length <= 16_384);
    let received = request.len();
    assert!(received <= start + length);
    request.resize(start + length, 0);
    stream
        .read_exact(&mut request[received..])
        .await
        .expect("complete request");
    request.split_off(start)
}

fn reply_to_request(request: &[u8]) -> Vec<u8> {
    let fields: Value = serde_json::from_slice(request).expect("origin payload");
    let csr = fields["csr"].as_str().expect("synthetic CSR");
    let content = csr
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    let der = base64ct::Base64::decode_vec(&content).expect("fixture request DER");
    let payload = serde_json::to_vec(&json!({"csr":Base64UrlUnpadded::encode_string(&der)}))
        .expect("request");
    let signed = issue_for_review(&payload, false);
    serde_json::to_vec(&json!({"success":true,"result":{"certificate":signed.body}}))
        .expect("origin reply")
}

#[tokio::test]
async fn a_busy_reader_does_not_repeat_the_origin_application_exchange() {
    let dir = TestDirectory::new("origin-contention");
    let live = registry();
    let plan = NativeCloudflareOriginCaPlan {
        domains: vec![DomainPatternPlan::Exact("mock.example.test".into())].into_boxed_slice(),
        auth: CloudflareAuthPlan::ApiToken(RedactedSecret::new("synthetic".into())),
        key_type: CertKeyType::P256,
        validity_days: 7,
        data_dir: dir.0.clone(),
        detour: None,
        detour_index: None,
        domain_resolver: None,
        detour_solely_self_dependent: false,
    };
    let provider = prepare_cf_provider("origin", &plan, &live.ntp_clock()).expect("prepare");
    let slot = Arc::clone(&provider.slot);
    let (client, mut peer) = tokio::io::duplex(32_768);
    let transport = Arc::new(InMemoryOrigin {
        endpoint: Mutex::new(Some(client)),
        calls: AtomicUsize::new(0),
    });
    let http = CertHttpClient {
        platform: weneed_platform_net::PlatformNetwork::default(),
        live_reload: Some(Arc::clone(&live)),
        transport: Some(transport.clone()),
        detour_index: None,
        domain_resolver: None,
        user_agent: "synthetic-origin".into(),
        trust: CertHttpTrust::Default,
    };
    let stop = CancellationToken::new();
    let worker = Box::pin(run_cloudflare_origin_ca_worker(
        provider,
        http,
        live.clone(),
        None,
        stop.clone(),
    ));
    let service = async {
        let update = slot.notify_update.notified();
        tokio::pin!(update);
        assert!(!update.as_mut().enable());
        let body = reply_to_request(&read_request(&mut peer).await);
        let root = dir
            .0
            .join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY);
        let reader = std::fs::File::open(root.join("storage.lock")).expect("ordinary reader");
        reader
            .try_lock_shared()
            .expect("no storage lock during request");
        let waiting = Store::observe_contention();
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        peer.write_all(headers.as_bytes()).await.expect("headers");
        peer.write_all(&body).await.expect("body");
        peer.flush().await.expect("deliver");
        waiting.cancelled().await;
        assert!(slot.current().is_none());
        drop(reader);
        update.await;
        stop.cancel();
    };
    tokio::time::timeout(Duration::from_secs(45), async {
        tokio::join!(biased;service,worker)
    })
    .await
    .expect("bounded origin exchange");
    assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
    let warm =
        prepare_cf_provider("origin", &plan, &live.ntp_clock()).expect("verified warm start");
    let active = slot.current().expect("active result");
    assert!(
        warm.slot
            .current()
            .is_some_and(|key| key.cert == active.cert)
    );
    assert_eq!(warm.slot.metadata(), slot.metadata());
    println!("origin downloads=1 published=true warm=true");
}
