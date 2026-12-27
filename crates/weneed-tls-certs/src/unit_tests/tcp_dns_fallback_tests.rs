// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MockTcpMode {
    StallUntilStopped,
    AnswerWithValidTxt,
}

struct MockFixture {
    server: SocketAddr,
    stop: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    query_signal: oneshot::Receiver<()>,
}

fn txt_answer_message(txid: u16, text: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(24 + text.len());
    msg.extend_from_slice(&txid.to_be_bytes());
    msg.extend_from_slice(&[0x81, 0x80, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    msg.push(0x00); // root owner name
    msg.extend_from_slice(&[0x00, 0x10, 0x00, 0x01]); // TYPE=TXT, CLASS=IN
    msg.extend_from_slice(&60_u32.to_be_bytes());
    let rdlen = u16::try_from(1 + text.len()).expect("test TXT rdata fits u16");
    msg.extend_from_slice(&rdlen.to_be_bytes());
    msg.push(u8::try_from(text.len()).expect("test TXT segment fits u8"));
    msg.extend_from_slice(text.as_bytes());
    msg
}

async fn bind_mock_pair() -> (UdpSocket, TcpListener, SocketAddr) {
    let mut tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("initial loopback TCP mock bind");
    for _ in 0..32 {
        let port = tcp_listener.local_addr().expect("mock local_addr").port();
        if let Ok(std_udp) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            std_udp.set_nonblocking(true).expect("mock UDP nonblocking");
            let udp_socket = UdpSocket::from_std(std_udp).expect("wrap mock UDP socket");
            let server = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            return (udp_socket, tcp_listener, server);
        }
        tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("retry loopback TCP mock bind");
    }
    let port = tcp_listener.local_addr().expect("final local_addr").port();
    let std_udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port))
        .expect("final loopback UDP bind on TCP port");
    std_udp
        .set_nonblocking(true)
        .expect("final mock UDP nonblocking");
    let udp_socket = UdpSocket::from_std(std_udp).expect("final wrap mock UDP socket");
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    (udp_socket, tcp_listener, server)
}

async fn read_exact_bounded(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &CancellationToken,
) -> bool {
    tokio::select! {
        biased;
        () = stop.cancelled() => false,
        r = stream.read_exact(buf) => r.is_ok(),
    }
}

async fn spawn_truncated_mock(mode: MockTcpMode, answer_text: &str) -> MockFixture {
    let (udp_socket, tcp_listener, server) = bind_mock_pair().await;
    let stop = CancellationToken::new();
    let task_stop = stop.clone();
    let answer = answer_text.to_owned();
    let (query_tx, query_signal) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut buf = [0_u8; 2048];
        let received = tokio::select! {
            biased;
            () = task_stop.cancelled() => return,
            r = udp_socket.recv_from(&mut buf) => r,
        };
        let Ok((n, peer)) = received else { return };
        if n < 12 {
            return;
        }
        let tc1_reply = [buf[0], buf[1], 0x82, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        let sent = tokio::select! {
            biased;
            () = task_stop.cancelled() => return,
            r = udp_socket.send_to(&tc1_reply, peer) => r,
        };
        if sent.is_err() {
            return;
        }
        let accepted = tokio::select! {
            biased;
            () = task_stop.cancelled() => return,
            r = tcp_listener.accept() => r,
        };
        let Ok((mut stream, _peer_addr)) = accepted else {
            return;
        };
        let mut len_buf = [0_u8; 2];
        if !read_exact_bounded(&mut stream, &mut len_buf, &task_stop).await {
            return;
        }
        let qlen = usize::from(u16::from_be_bytes(len_buf));
        if !(12..=2048).contains(&qlen) {
            return;
        }
        let mut qbody = vec![0_u8; qlen];
        if !read_exact_bounded(&mut stream, &mut qbody, &task_stop).await {
            return;
        }
        let _ = query_tx.send(());
        match mode {
            MockTcpMode::AnswerWithValidTxt => {
                let reply_body =
                    txt_answer_message(u16::from_be_bytes([qbody[0], qbody[1]]), &answer);
                let Ok(rplen) = u16::try_from(reply_body.len()) else {
                    return;
                };
                let mut frame = Vec::with_capacity(2 + reply_body.len());
                frame.extend_from_slice(&rplen.to_be_bytes());
                frame.extend_from_slice(&reply_body);
                let _ = stream.write_all(&frame).await;
            }
            MockTcpMode::StallUntilStopped => {
                // Keep accepted TCP connection open and silent until fixture stop.
                task_stop.cancelled().await;
            }
        }
    });
    MockFixture {
        server,
        stop,
        task,
        query_signal,
    }
}

async fn stop_mock(stop: &CancellationToken, task: tokio::task::JoinHandle<()>) {
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("DNS fixture stopped")
        .expect("DNS fixture joined");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_tcp_response_times_out_at_query_deadline() {
    let MockFixture {
        server,
        stop,
        task,
        query_signal,
    } = spawn_truncated_mock(MockTcpMode::StallUntilStopped, "unused").await;
    let platform = PlatformNetwork::default();
    let cancel_token = CancellationToken::new();
    let outcome = tokio::time::timeout(
        Duration::from_secs(8),
        query_dns_txt_records_with_platform(
            &platform,
            server,
            "deadline-txt.example.test",
            Duration::from_secs(3),
            &cancel_token,
        ),
    )
    .await;
    let signal_ok = matches!(
        tokio::time::timeout(Duration::from_secs(8), query_signal).await,
        Ok(Ok(()))
    );
    stop_mock(&stop, task).await;

    assert!(
        signal_ok,
        "mock must observe full TCP DNS query before client waits for response"
    );
    assert!(
        matches!(&outcome, Ok(Err(msg)) if msg == "TCP DNS-01 TXT exchange timed out"),
        "expected TCP DNS timeout, got {outcome:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_tcp_response_aborts_on_cancellation() {
    let MockFixture {
        server,
        stop,
        task,
        mut query_signal,
    } = spawn_truncated_mock(MockTcpMode::StallUntilStopped, "unused").await;
    let platform = PlatformNetwork::default();
    let cancel_token = CancellationToken::new();
    let task_cancel = cancel_token.clone();
    let mut client_task = tokio::spawn(async move {
        query_dns_txt_records_with_platform(
            &platform,
            server,
            "cancel-txt.example.test",
            Duration::from_secs(60),
            &task_cancel,
        )
        .await
    });

    let signal_ok = matches!(
        tokio::time::timeout(Duration::from_secs(8), &mut query_signal).await,
        Ok(Ok(()))
    );
    if signal_ok {
        cancel_token.cancel();
    }
    let timeout_res = if signal_ok {
        tokio::time::timeout(Duration::from_secs(8), &mut client_task)
            .await
            .ok()
    } else {
        None
    };
    if timeout_res.is_none() {
        client_task.abort();
        let _ = client_task.await;
    }
    let converged =
        matches!(&timeout_res, Some(Ok(Err(msg))) if msg == "TCP DNS-01 TXT exchange cancelled");
    stop_mock(&stop, task).await;

    assert!(
        signal_ok,
        "mock must observe full TCP DNS query from client before cancellation is triggered"
    );
    assert!(
        converged,
        "expected cancellation during TCP DNS exchange, got {timeout_res:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn valid_tcp_fallback_response_parses_unchanged() {
    let MockFixture {
        server, stop, task, ..
    } = spawn_truncated_mock(MockTcpMode::AnswerWithValidTxt, "tcp-fallback-txt-value").await;
    let platform = PlatformNetwork::default();
    let cancel_token = CancellationToken::new();
    let outcome = tokio::time::timeout(
        Duration::from_secs(8),
        query_dns_txt_records_with_platform(
            &platform,
            server,
            "ok-txt.example.test",
            Duration::from_secs(3),
            &cancel_token,
        ),
    )
    .await;
    stop_mock(&stop, task).await;

    let records = outcome
        .expect("valid TCP DNS-01 fallback must finish within outer guard")
        .expect("valid TCP DNS-01 fallback must return Ok records");
    assert_eq!(records, vec!["tcp-fallback-txt-value".to_owned()]);
}
