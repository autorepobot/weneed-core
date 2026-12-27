// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::connection_policy::PolicyEnforcer;
use std::sync::Arc;
use weneed_config_adapter::NativeConnectionPolicyPlan;
use weneed_platform_net::NtpClock;

#[tokio::test]
async fn same_poll_revocation_stops_admission_and_skips_shutdown() {
    let enforcer = Arc::new(PolicyEnforcer::new(
        NativeConnectionPolicyPlan::default(),
        Arc::new(NtpClock::new(false)),
    ));
    for branch in 0..4 {
        let tokens = std::array::from_fn::<_, 4, _>(|_| CancellationToken::new());
        let account = enforcer
            .admit_carrier_session("metered", None, None, None)
            .expect("admit parent");
        let policy = account
            .try_admit_substream(tokens[3].clone())
            .expect("admit logical stream");
        let control = DatagramControl::new(&tokens[0], Some(&tokens[1]), &tokens[2], Some(&policy));
        let mut submissions = 0;
        let result = control
            .run(async {
                control.check_admission().expect("initially available");
                tokens[branch].cancel();
                control.check_admission()?;
                submissions += 1;
                Ok(())
            })
            .await;
        assert_eq!(
            submissions, 0,
            "withdrawn branch {branch} started an upload"
        );
        let shutdown = async { panic!("withdrawal started a graceful close") };
        assert!(
            !control
                .finish(shutdown, result)
                .await
                .expect("cancellation")
        );
    }
}

#[tokio::test]
async fn a_cancelled_writer_cannot_resume_a_ready_suffix() {
    use crate::udp_hooks::UdpDispatchError;
    use crate::udp_hooks::submission::credit::{Routed, Unclaimed};
    let session = CancellationToken::new();
    let account = CancellationToken::new();
    let control = DatagramControl::new(&session, Some(&account), &session, None);
    let mut missing = Unclaimed::default();
    let (packet, receipt) = Routed::metered(&mut missing)
        .with_admission(control.admission())
        .prepare(vec![0; 4]);
    let mut polls = 0;
    let result = {
        let resumed = std::future::poll_fn(|_| {
            polls += 1;
            if polls == 1 {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok(()))
            }
        });
        let mut write = std::pin::pin!(packet.write(resumed));
        tokio::select! {
            biased;
            outcome = &mut write => panic!("no ready suffix yet: {outcome:?}"),
            () = std::future::ready(()) => {}
        }
        account.cancel();
        write.await
    };
    assert_eq!(polls, 1);
    assert!(packet.abandoned());
    assert_eq!(
        result,
        Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled))
    );
    packet.complete(&result);
    assert_eq!(receipt.wait(&session, 1).await, result);
    assert!(missing.into_totals().next().is_none());
}

#[tokio::test]
async fn independent_writer_errors_still_reach_the_owner() {
    let stop = CancellationToken::new();
    let control = DatagramControl::new(&stop, None, &stop, None);
    let failure = Some(Err(SocksSessionError::Dispatch(
        TcpDispatchError::Cancelled,
    )));
    assert!(matches!(
        control.finish(std::future::pending(), failure).await,
        Err(SocksSessionError::Dispatch(TcpDispatchError::Cancelled))
    ));
    stop.cancel();
    let withdrawn = Some(Err(SocksSessionError::Dispatch(
        TcpDispatchError::Platform(crate::PlatformNetworkError::Cancelled),
    )));
    assert!(
        !control
            .finish(std::future::pending(), withdrawn)
            .await
            .expect("confirmed platform cancellation")
    );
    let failure = Some(Err(write_failure(&io::ErrorKind::BrokenPipe.into())));
    assert!(matches!(
        control.finish(std::future::pending(), failure).await,
        Err(SocksSessionError::RelayIo {
            kind: io::ErrorKind::BrokenPipe,
            ..
        })
    ));
}
