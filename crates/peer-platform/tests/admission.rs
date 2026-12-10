//! Cross-driver admission and replay contracts.
use peer_platform::{
    AttemptScope, ConnectionPolicy, LeaseLoss, WifiBand, WifiCapabilities, WifiRole,
    WirelessImpact, WirelessPlan,
};
use std::{
    io,
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

#[test]
fn one_authorization_survives_concurrent_callbacks_and_stale_generations_fail() {
    let scope = AttemptScope::default();
    let deadline = Instant::now() + Duration::from_secs(30);
    let attempt = scope.begin(9, deadline).unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let jobs: Vec<_> = (0..2)
        .map(|_| {
            let attempt = attempt.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                attempt.authorize_side_effect().is_ok()
            })
        })
        .collect();
    assert_eq!(
        jobs.into_iter()
            .map(|j| j.join().unwrap())
            .filter(|ok| *ok)
            .count(),
        1
    );
    let replacement = scope.begin(9, deadline).unwrap();
    assert!(replacement.generation() > attempt.generation());
    assert_eq!(
        attempt.check().unwrap_err().kind(),
        io::ErrorKind::Interrupted
    );
    let expired = scope.begin(10, Instant::now()).unwrap();
    assert!(replacement.authorize_side_effect().is_err());
    assert_eq!(
        expired.authorize_side_effect().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[test]
fn sticky_loss_and_policy_cover_unknown_bands_and_disruption() {
    let loss = LeaseLoss::default();
    let mut early = loss.subscribe();
    loss.mark_lost();
    assert!(early.has_changed().unwrap() && *early.borrow_and_update());
    loss.mark_lost();
    assert!(!early.has_changed().unwrap());
    assert!(loss.is_lost() && *loss.subscribe().borrow());

    let mut plan = WirelessPlan::new(WifiRole::SoftAp);
    let caps = WifiCapabilities {
        roles: vec![plan.role],
        ..WifiCapabilities::default()
    };
    let impact = WirelessImpact {
        may_interrupt_uplink: true,
        credentials_ready: true,
        authorized: true,
    };
    assert!(!ConnectionPolicy::default().permits(&caps, &plan, impact));
    let policy = ConnectionPolicy {
        allow_uplink_change: true,
        ..ConnectionPolicy::default()
    };
    assert!(policy.permits(&caps, &plan, impact));
    assert!(!policy.permits(
        &caps,
        &plan,
        WirelessImpact {
            credentials_ready: false,
            ..impact
        }
    ));
    assert!(!policy.permits(
        &caps,
        &plan,
        WirelessImpact {
            authorized: false,
            ..impact
        }
    ));
    plan.band = Some(WifiBand::Ghz6);
    assert!(!policy.permits(&caps, &plan, impact));
}
