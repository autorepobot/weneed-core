// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::native_socks_transport::{NativeFrontendReport, StreamingRelayReport};
use crate::vless_raw_state::RawSessionFacts;
use weneed_reality_server_flight::CancellationToken;

struct Reader;

impl NativeSocksRead for Reader {
    fn read<'a>(
        &'a mut self,
        output: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        if let Some(first) = output.first_mut() {
            *first = 42;
            return std::future::ready(Ok(1));
        }
        std::future::ready(Ok(0))
    }
}

struct Writer {
    carrier: CancellationToken,
    skip: CancellationToken,
    abort: CancellationToken,
    receipt: RawSessionFacts,
}

impl NativeSocksWrite for Writer {
    fn session_id(&self) -> Option<&str> {
        Some("child")
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        Some(197)
    }

    fn first_payload_wait(&self) -> Option<Duration> {
        Some(Duration::from_secs(1))
    }

    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<CancellationToken> {
        Some(self.carrier.clone())
    }

    fn write<'a>(
        &'a mut self,
        input: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.receipt.update(|s| {
            s.payload_write_accepted_bytes += input.len() as u64;
            s.first_payload_write_at.get_or_insert_with(Instant::now);
        });
        std::future::ready(Ok(input.len()))
    }

    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        std::future::ready(Ok(()))
    }

    fn skip_graceful_close(&self) {
        self.skip.cancel();
    }

    fn abort_session(&self) {
        self.abort.cancel();
    }
}

impl NativeStreamingWrite for Writer {
    type EndObservation = StreamUploadEnd;

    fn end_policy(&self) -> StreamEndPolicy {
        StreamEndPolicy::FramedResponse
    }

    fn end_watch(&self) -> StreamEndWatch {
        StreamEndWatch::CarrierClose(self.carrier.clone())
    }

    fn finish_upload(
        &mut self,
    ) -> impl Future<Output = io::Result<Self::EndObservation>> + Send + '_ {
        std::future::ready(Ok(StreamUploadEnd::RequestTerminalFlushed {
            at: Instant::now(),
        }))
    }
}

impl CaptureNativeWrite<Writer> for AsyncRawSocksSessionReport {
    fn capture_write(&mut self, writer: &Writer, admitted_at: Instant) -> Option<Instant> {
        self.capture_writer_facts(&writer.receipt, admitted_at)
    }
}

#[tokio::test]
async fn boxed_stream_forwards_policy_progress_and_distinct_close_signals() {
    let carrier = CancellationToken::new();
    let skip = CancellationToken::new();
    let abort = CancellationToken::new();
    let (mut reader, mut writer) = box_native_stream(
        Reader,
        Writer {
            carrier: carrier.clone(),
            skip: skip.clone(),
            abort: abort.clone(),
            receipt: RawSessionFacts::new(),
        },
    );
    assert_eq!(writer.session_id(), Some("child"));
    assert_eq!(writer.preferred_write_chunk(), Some(197));
    assert_eq!(writer.first_payload_wait(), Some(Duration::from_secs(1)));
    assert_eq!(writer.end_policy(), StreamEndPolicy::FramedResponse);
    let StreamEndWatch::CarrierClose(signal) = writer.end_watch() else {
        panic!("carrier signal missing");
    };
    let mut value = [0];
    let mut report = AsyncRawSocksSessionReport::new_report();
    let start = Instant::now();
    assert_eq!(report.capture_write(&writer, start), None);
    assert_eq!(reader.read(&mut value).await.expect("read"), 1);
    assert_eq!(value, [42]);
    assert_eq!(writer.write(b"held").await.expect("write"), 4);
    let first = report.capture_write(&writer, start).expect("first write");
    assert_eq!(
        report.timings.first_upload_submitted,
        Some(first.saturating_duration_since(start))
    );
    let receipt = writer.finish_upload().await.expect("request marker");
    <AsyncRawSocksSessionReport as StreamingRelayReport<BoxedNativeWrite>>::upload_finished(
        &mut report,
        receipt,
        start,
    );
    assert_eq!(report.upload_end, Some(receipt));
    carrier.cancel();
    assert!(signal.is_cancelled());
    #[cfg(feature = "transport-mkcp")]
    assert!(writer.peer_upload_stop().expect("peer stop").is_cancelled());
    writer.skip_graceful_close();
    assert!(skip.is_cancelled() && !abort.is_cancelled());
    writer.abort_session();
    assert!(abort.is_cancelled());
    writer.close_session().await.expect("release");
}
