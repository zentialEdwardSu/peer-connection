//! Deterministic protocol tests for established V5 sessions.

use std::time::Duration;

use peer_core::{
    Action, Carrier, ClockRegression, Command, Core, Event, INITIAL_PIPE_CREDIT, LinkIdentity,
    LinkRoute, MAX_PENDING_CALLS, MAX_PIPES, MAX_QUEUED_CONTROLS, Medium, NetworkRole, Role, Route,
    SessionError, SessionEvent,
};
use peer_proto::{Frame, MAX_PAYLOAD_LEN, MessageType};

const NOW: Duration = Duration::ZERO;

fn server() -> Core {
    Core::new(Route {
        medium: Medium::Lan,
        carrier: Carrier::Tcp,
        role: Role::Server,
    })
}

fn send_to(sender: &mut Core, receiver: &mut Core) -> Vec<Action> {
    let frame = sender.poll_outbound().expect("frame to send");
    receiver.handle(Event::FrameReceived(frame), NOW).unwrap()
}

fn open(client: &mut Core, server: &mut Core, name: &str) -> u64 {
    let id = client
        .submit(Command::Open(name.into()), NOW)
        .unwrap()
        .unwrap();
    assert_eq!(
        send_to(client, server),
        [Action::Deliver(SessionEvent::PipeOpen {
            id,
            name: name.into()
        })]
    );
    server.submit(Command::Accept(id), NOW).unwrap();
    assert_eq!(
        send_to(server, client),
        [Action::Deliver(SessionEvent::PipeAccepted(id))]
    );
    id
}

#[test]
fn route_generation_and_lease_guard_loss_without_advancing_virtual_clock() {
    let identity = LinkIdentity {
        lease_id: Some(9),
        generation: 2,
    };
    let route = LinkRoute {
        medium: Medium::WifiDirect,
        carrier: Carrier::Tcp,
        local_role: NetworkRole::P2pGo,
        remote_role: NetworkRole::LegacySta,
        identity,
    };
    let mut core = Core::new_with_link(route, Role::Client);
    assert_eq!(core.link_route(), route);
    for incorrect in [
        LinkIdentity {
            generation: 1,
            ..identity
        },
        LinkIdentity {
            lease_id: Some(8),
            ..identity
        },
    ] {
        assert_eq!(
            core.handle_link(incorrect, Event::Disconnected, Duration::MAX),
            Err(SessionError::StaleLink)
        );
    }
    let now = Duration::from_secs(1);
    let frame = Frame::new(MessageType::Ping, u64::MAX, vec![42]).unwrap();
    let pong = Frame::new(MessageType::Pong, u64::MAX, vec![42]).unwrap();
    assert_eq!(
        core.handle_link(identity, Event::FrameReceived(frame.clone()), now),
        Ok(vec![Action::SendFrame(pong)])
    );
    assert_eq!(
        core.handle(Event::FrameReceived(frame), NOW),
        Err(SessionError::Clock(ClockRegression {
            previous: now,
            current: NOW
        }))
    );
    assert_eq!(
        core.handle_link(identity, Event::Disconnected, now),
        Ok(vec![Action::Deliver(SessionEvent::Disconnected)])
    );
    assert_eq!(core.handle(Event::Disconnected, now), Ok(vec![]));
    assert_eq!(
        core.submit(Command::Notify(vec![]), now),
        Err(SessionError::Disconnected)
    );
}

#[test]
fn calls_notifications_failures_and_quotas() {
    let mut client = Core::default();
    let mut server = server();
    for index in 0..MAX_PENDING_CALLS {
        let id = client
            .submit(Command::Call(vec![42]), NOW)
            .unwrap()
            .unwrap();
        assert_eq!(id, u64::try_from(2 * index + 1).unwrap());
        assert_eq!(
            send_to(&mut client, &mut server),
            [Action::Deliver(SessionEvent::Call {
                id,
                payload: vec![42]
            })]
        );
    }
    assert_eq!(
        client.submit(Command::Call(vec![]), NOW),
        Err(SessionError::QuotaExceeded)
    );

    // A peer can bypass its own local admission logic.
    let overflow = Frame::new(
        MessageType::Call,
        u64::try_from(2 * MAX_PENDING_CALLS + 1).unwrap(),
        vec![],
    )
    .unwrap();
    assert_eq!(
        server.handle(Event::FrameReceived(overflow), NOW),
        Ok(vec![])
    );
    let refusal = server.poll_outbound().unwrap();
    assert_eq!(refusal.message_type(), MessageType::Error);
    assert_ne!(refusal.payload(), &[0, 0]);

    server
        .submit(
            Command::Reply {
                id: 1,
                payload: vec![7],
            },
            NOW,
        )
        .unwrap();
    assert_eq!(
        send_to(&mut server, &mut client),
        [Action::Deliver(SessionEvent::Reply {
            id: 1,
            payload: vec![7]
        })]
    );
    server
        .submit(
            Command::Fail {
                id: 3,
                code: 17,
                message: "failed".into(),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(
        send_to(&mut server, &mut client),
        [Action::Deliver(SessionEvent::CallFailed {
            id: 3,
            code: 17,
            message: "failed".into()
        })]
    );

    for _ in 0..MAX_QUEUED_CONTROLS {
        server.submit(Command::Notify(vec![9]), NOW).unwrap();
    }
    assert_eq!(
        server.submit(Command::Notify(vec![9]), NOW),
        Err(SessionError::QuotaExceeded)
    );
    assert_eq!(
        send_to(&mut server, &mut client),
        [Action::Deliver(SessionEvent::Notify(vec![9]))]
    );
}

#[test]
fn rejects_wrong_parity_duplicate_ids_and_replies_before_send() {
    let mut server = server();
    let wrong_parity = Frame::new(MessageType::Call, 2, vec![]).unwrap();
    assert!(matches!(
        server.handle(Event::FrameReceived(wrong_parity), NOW),
        Err(SessionError::Protocol(_))
    ));
    let open = Frame::new(MessageType::PipeOpen, 1, b"one".to_vec()).unwrap();
    server.handle(Event::FrameReceived(open), NOW).unwrap();
    let duplicate = Frame::new(MessageType::Call, 1, vec![]).unwrap();
    assert!(matches!(
        server.handle(Event::FrameReceived(duplicate), NOW),
        Err(SessionError::Protocol(_))
    ));
    let id = server.submit(Command::Call(vec![]), NOW).unwrap().unwrap();
    assert_eq!(id, 2);
    let early = Frame::new(MessageType::Reply, id, vec![]).unwrap();
    assert!(matches!(
        server.handle(Event::FrameReceived(early), NOW),
        Err(SessionError::Protocol(_))
    ));
    let pair = Frame::new(MessageType::Pair, 0, vec![7]).unwrap();
    assert!(matches!(
        server.handle(Event::FrameReceived(pair), NOW),
        Err(SessionError::Protocol(_))
    ));
    let query = Frame::new(MessageType::Upgrade, 91, vec![0]).unwrap();
    assert_eq!(server.handle(Event::FrameReceived(query), NOW), Ok(vec![]));
    assert_eq!(
        server.poll_outbound().unwrap().message_type(),
        MessageType::Call
    );
    assert_eq!(
        server.poll_outbound(),
        Some(Frame::new(MessageType::Upgrade, 91, vec![1]).unwrap())
    );
    let scope_error = Frame::new(MessageType::Error, 0, vec![0, 9, b'x']).unwrap();
    assert_eq!(
        server.handle(Event::FrameReceived(scope_error), NOW),
        Err(SessionError::RemoteConnection {
            code: 9,
            message: "x".into()
        })
    );
}

#[test]
fn replenishes_credit_after_consumption_and_preserves_half_close() {
    let mut tx = Core::default();
    let mut rx = server();
    let id = open(&mut tx, &mut rx, "file");
    let mut total = 0;
    while tx.pipe_write_capacity(id) != 0 {
        let bytes = vec![5; tx.pipe_write_capacity(id)];
        total += bytes.len();
        tx.submit(
            Command::Data {
                id,
                bytes: bytes.clone(),
            },
            NOW,
        )
        .unwrap();
        assert_eq!(
            send_to(&mut tx, &mut rx),
            [Action::Deliver(SessionEvent::PipeData { id, bytes })]
        );
    }
    assert_eq!(total, INITIAL_PIPE_CREDIT as usize);
    assert_eq!(
        tx.submit(Command::Data { id, bytes: vec![1] }, NOW),
        Err(SessionError::QuotaExceeded)
    );
    let overdraw = Frame::new(MessageType::PipeData, id, vec![1]).unwrap();
    assert!(matches!(
        rx.handle(Event::FrameReceived(overdraw), NOW),
        Err(SessionError::Protocol(_))
    ));
    rx.submit(Command::Consume { id, bytes: 1 }, NOW).unwrap();
    rx.submit(Command::Consume { id, bytes: 2 }, NOW).unwrap();
    let credit = rx.poll_outbound().unwrap();
    assert_eq!(credit.payload(), [0, 0, 0, 3]);
    tx.handle(Event::FrameReceived(credit), NOW).unwrap();
    assert_eq!(tx.pipe_write_capacity(id), 3);
    tx.submit(Command::Data { id, bytes: vec![9] }, NOW)
        .unwrap();
    tx.submit(Command::Fin(id), NOW).unwrap();
    assert_eq!(
        send_to(&mut tx, &mut rx),
        [Action::Deliver(SessionEvent::PipeData {
            id,
            bytes: vec![9]
        })]
    );
    assert_eq!(
        send_to(&mut tx, &mut rx),
        [Action::Deliver(SessionEvent::PipeFin(id))]
    );
    rx.submit(Command::Data { id, bytes: vec![6] }, NOW)
        .unwrap();
    rx.submit(Command::Fin(id), NOW).unwrap();
    assert_eq!(
        send_to(&mut rx, &mut tx),
        [Action::Deliver(SessionEvent::PipeData {
            id,
            bytes: vec![6]
        })]
    );
    assert_eq!(
        send_to(&mut rx, &mut tx),
        [Action::Deliver(SessionEvent::PipeFin(id))]
    );
    for (core, consumed) in [(&mut rx, INITIAL_PIPE_CREDIT - 2), (&mut tx, 1)] {
        core.submit(
            Command::Consume {
                id,
                bytes: consumed,
            },
            NOW,
        )
        .unwrap();
        assert_eq!(core.poll_outbound(), None);
        assert!(matches!(
            core.submit(Command::Fin(id), NOW),
            Err(SessionError::InvalidCommand(_))
        ));
    }
}

#[test]
fn control_priority_has_a_bound_and_ready_pipes_take_turns() {
    let mut client = Core::default();
    let mut server = server();
    let first = open(&mut client, &mut server, "first");
    let second = open(&mut client, &mut server, "second");
    for _ in 0..2 {
        for id in [first, second] {
            client
                .submit(Command::Data { id, bytes: vec![5] }, NOW)
                .unwrap();
        }
    }
    for _ in 0..10 {
        client.submit(Command::Notify(vec![1]), NOW).unwrap();
    }
    for _ in 0..8 {
        assert_eq!(
            client.poll_outbound().unwrap().message_type(),
            MessageType::Notify
        );
    }
    let data = client.poll_outbound().unwrap();
    assert_eq!(
        (data.message_type(), data.request_id()),
        (MessageType::PipeData, first)
    );
    for _ in 0..2 {
        assert_eq!(
            client.poll_outbound().unwrap().message_type(),
            MessageType::Notify
        );
    }
    for id in [second, first, second] {
        let data = client.poll_outbound().unwrap();
        assert_eq!(
            (data.message_type(), data.request_id()),
            (MessageType::PipeData, id)
        );
    }
    assert_eq!(client.poll_outbound(), None);
}

#[test]
fn pipe_admission_is_bounded_and_reset_cleans_queued_data() {
    let mut client = Core::default();
    let mut server = server();
    let pipe_ids: Vec<_> = (0..MAX_PIPES)
        .map(|_| open(&mut client, &mut server, "test"))
        .collect();
    assert_eq!(
        client.submit(Command::Open("extra".into()), NOW),
        Err(SessionError::QuotaExceeded)
    );
    let overflow = Frame::new(
        MessageType::PipeOpen,
        u64::try_from(2 * MAX_PIPES + 1).unwrap(),
        b"extra".to_vec(),
    )
    .unwrap();
    assert_eq!(
        server.handle(Event::FrameReceived(overflow), NOW),
        Ok(vec![])
    );
    assert_eq!(
        server.poll_outbound().unwrap().message_type(),
        MessageType::PipeReject
    );
    let id = pipe_ids[0];
    client
        .submit(
            Command::Data {
                id,
                bytes: vec![0; MAX_PAYLOAD_LEN],
            },
            NOW,
        )
        .unwrap();
    client
        .submit(
            Command::Reset {
                id,
                code: 7,
                message: "cancelled".into(),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(
        send_to(&mut client, &mut server),
        [Action::Deliver(SessionEvent::PipeReset {
            id,
            code: 7,
            message: "cancelled".into()
        })]
    );
    assert_eq!(client.poll_outbound(), None);

    let id = client
        .submit(Command::Open("unsent".into()), NOW)
        .unwrap()
        .unwrap();
    client
        .submit(
            Command::Reset {
                id,
                code: 7,
                message: String::new(),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(client.poll_outbound(), None);

    let id = client
        .submit(Command::Open("rejected".into()), NOW)
        .unwrap()
        .unwrap();
    assert!(matches!(
        send_to(&mut client, &mut server).as_slice(),
        [Action::Deliver(SessionEvent::PipeOpen { .. })]
    ));
    server
        .submit(
            Command::Reject {
                id,
                code: 8,
                message: String::new(),
            },
            NOW,
        )
        .unwrap();
    assert_eq!(
        send_to(&mut server, &mut client),
        [Action::Deliver(SessionEvent::PipeRejected {
            id,
            code: 8,
            message: String::new()
        })]
    );
}

#[test]
fn disconnected_calls_notifications_and_pipe_data_are_never_replayed() {
    let mut before = Core::default();
    let mut peer = server();
    let id = open(&mut before, &mut peer, "sync");
    before
        .submit(Command::Call(b"delete file".to_vec()), NOW)
        .unwrap();
    before
        .submit(Command::Notify(b"write file".to_vec()), NOW)
        .unwrap();
    before
        .submit(Command::Data { id, bytes: vec![7] }, NOW)
        .unwrap();
    assert_eq!(
        before.handle(Event::Disconnected, NOW),
        Ok(vec![Action::Deliver(SessionEvent::Disconnected)])
    );
    assert_eq!(before.poll_outbound(), None);
    assert_eq!(Core::new(before.route()).poll_outbound(), None);
}
