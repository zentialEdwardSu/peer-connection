use std::{
    io,
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use peer_platform::{LeaseLoss, WirelessAttempt};

use super::{
    group_command,
    supervisor::{GroupSupervisor, Heartbeat},
};

const SUPERVISOR: &str = r#"
set -eu
IFS= read -r ssid; IFS= read -r psk; IFS= read -r pulse
test "$ssid" = "DIRECT-fixture" && test "${#psk}" = 64 && test "$pulse" = "beat"
case "$1" in
    rejected) exit 1;;
    pending) ;;
    *) printf 'ready 57 18 23 192.168.49.25 %s\n' "$1";;
esac
while IFS= read -r pulse; do
    case "$pulse" in
        beat) if test "$2" = crash; then echo lost; exit 2; fi;;
        close) echo lost; exit 0;;
        *) exit 1;;
    esac
done
echo lost
exit 1
"#;

fn attempt() -> WirelessAttempt {
    WirelessAttempt::new(1, 57, Instant::now() + Duration::from_secs(5))
}

fn mock(mode: &str, behavior: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", SUPERVISOR, "mock", mode, behavior])
        .stderr(Stdio::null());
    command
}

fn supervise(
    mode: &str,
    behavior: &str,
    attempt: &WirelessAttempt,
    heartbeat: Option<Heartbeat>,
) -> io::Result<(GroupSupervisor, super::supervisor::Ready)> {
    GroupSupervisor::start(
        mock(mode, behavior),
        attempt,
        b"DIRECT-fixture",
        &[b'a'; 64],
        heartbeat,
    )
}

fn wait_lost(loss: &LeaseLoss) {
    let limit = Instant::now() + Duration::from_secs(3);
    while !loss.is_lost() {
        assert!(Instant::now() < limit);
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn legacy_command_keeps_the_existing_arguments() {
    let daemon = Path::new("/bin/peer-connectiond");
    let owner = Ipv4Addr::new(192, 168, 49, 1);
    for (mhz, arg) in [(None, "same"), (Some(2437), "2437"), (Some(5200), "5200")] {
        let cmd = group_command(daemon, owner, mhz, true).unwrap();
        assert!(cmd.get_args().any(|value| value == arg));
    }
    assert!(group_command(daemon, Ipv4Addr::LOCALHOST, 5220, false).is_err());
}

#[test]
fn owned_same_channel_and_cross_channel_generations_close_idempotently() {
    for frequency in [5200, 2437] {
        let (group, ready) = supervise(
            &frequency.to_string(),
            "live",
            &attempt(),
            Some(Arc::new(|| true)),
        )
        .unwrap();
        assert_eq!(ready.generation, 57);
        assert_eq!(ready.frequency, frequency);
        assert_eq!(ready.source, Ipv4Addr::new(192, 168, 49, 25));
        assert!(!group.loss().is_lost());
        group.close().unwrap();
        wait_lost(group.loss());
        group.close().unwrap();
    }
}

#[test]
fn original_heartbeat_loss_propagates_and_closes_the_control_pipe() {
    let healthy = Arc::new(AtomicBool::new(true));
    let state = healthy.clone();
    let (group, _) = supervise(
        "2437",
        "live",
        &attempt(),
        Some(Arc::new(move || state.load(Ordering::Acquire))),
    )
    .unwrap();
    healthy.store(false, Ordering::Release);
    wait_lost(group.loss());
    assert_eq!(
        group.close().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn supervisor_exit_marks_loss_without_waiting_for_an_explicit_close() {
    let (group, _) = supervise("5200", "crash", &attempt(), None).unwrap();
    wait_lost(group.loss());
    assert_eq!(
        group.close().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
}

#[test]
fn cancelling_preparation_unblocks_and_cancelling_a_live_lease_marks_loss() {
    let preparing = attempt();
    let child_attempt = preparing.clone();
    let worker = thread::spawn(move || supervise("pending", "live", &child_attempt, None));
    thread::sleep(Duration::from_millis(100));
    preparing.cancel();
    assert!(matches!(worker.join().unwrap(), Err(e) if e.kind() == io::ErrorKind::Interrupted));

    let active = attempt();
    let (group, _) = supervise("5200", "live", &active, None).unwrap();
    active.cancel();
    wait_lost(group.loss());
    group.close().unwrap();
}

#[test]
fn startup_failure_and_wrong_frequency_never_release_a_lease() {
    assert!(supervise("rejected", "live", &attempt(), None).is_err());
    assert!(supervise("9999", "live", &attempt(), None).is_err());
}
