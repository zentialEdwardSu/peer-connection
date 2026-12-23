//! Deterministic protocol tests for established V5 sessions.

use peer_core::{
    Action, Carrier, Command, Core, Event, INITIAL_PIPE_CREDIT, LinkIdentity, LinkRoute,
    MAX_PENDING_CALLS, MAX_PIPES, MAX_QUEUED_CONTROLS, Medium, NetworkRole, Role, Route,
    SessionError, SessionEvent,
};
use peer_proto::{Frame, MAX_PAYLOAD_LEN, MessageType};

fn server() -> Core {
    Core::new(Route {
        medium: Medium::Lan,
        carrier: Carrier::Tcp,
        role: Role::Server,
    })
}

fn send_to(sender: &mut Core, receiver: &mut Core) -> Vec<Action> {
    let frame = sender.poll_outbound().expect("frame to send");
    receiver.handle(Event::FrameReceived(frame)).unwrap()
}

fn open(client: &mut Core, server: &mut Core, name: &str) -> u64 {
    let id = client.submit(Command::Open(name.into())).unwrap().unwrap();
    assert_eq!(
        send_to(client, server),
        [Action::Deliver(SessionEvent::PipeOpen {
            id,
            name: name.into()
        })]
    );
    server.submit(Command::Accept(id)).unwrap();
    assert_eq!(
        send_to(server, client),
        [Action::Deliver(SessionEvent::PipeAccepted(id))]
    );
    id
}

#[test]
fn disconnect_preserves_route_metadata_and_is_idempotent() {
    let route = LinkRoute {
        medium: Medium::WifiDirect,
        carrier: Carrier::Tcp,
        local_role: NetworkRole::P2pGo,
        remote_role: NetworkRole::LegacySta,
        identity: LinkIdentity {
            lease_id: Some(9),
            generation: 2,
        },
    };
    let mut core = Core::new_with_link(route, Role::Client);
    assert_eq!(core.link_route(), route);
    assert_eq!(
        core.handle(Event::Disconnected),
        Ok(vec![Action::Deliver(SessionEvent::Disconnected)])
    );
    assert_eq!(core.handle(Event::Disconnected), Ok(vec![]));
    assert_eq!(
        core.submit(Command::Notify(vec![])),
        Err(SessionError::Disconnected)
    );
}

#[test]
fn usb_route_can_open_pipe_with_lan_peer() {
    let route = LinkRoute {
        medium: Medium::Usb,
        carrier: Carrier::Tcp,
        local_role: NetworkRole::Unspecified,
        remote_role: NetworkRole::Unspecified,
        identity: LinkIdentity {
            lease_id: Some(3),
            generation: 0,
        },
    };
    let mut client = Core::new_with_link(route, Role::Client);
    assert_eq!(client.link_route(), route);
    assert_eq!(open(&mut client, &mut server(), "usb"), 1);
}

#[test]
fn calls_notifications_failures_and_quotas() {
    let mut client = Core::default();
    let mut server = server();
    for index in 0..MAX_PENDING_CALLS {
        let id = client.submit(Command::Call(vec![42])).unwrap().unwrap();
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
        client.submit(Command::Call(vec![])),
        Err(SessionError::QuotaExceeded)
    );

    // A peer can bypass its own local admission logic.
    let overflow = Frame::new(
        MessageType::Call,
        u64::try_from(2 * MAX_PENDING_CALLS + 1).unwrap(),
        vec![],
    )
    .unwrap();
    for _ in 0..MAX_QUEUED_CONTROLS {
        server.submit(Command::Notify(vec![1])).unwrap();
    }
    let Some(Action::SendFrame(refusal)) =
        server.handle_one(Event::FrameReceived(overflow)).unwrap()
    else {
        panic!("expected direct call rejection");
    };
    for _ in 0..MAX_QUEUED_CONTROLS {
        assert_eq!(
            server.poll_outbound().unwrap().message_type(),
            MessageType::Notify
        );
    }
    assert_eq!(refusal.message_type(), MessageType::Error);
    assert_ne!(refusal.payload(), &[0, 0]);

    server
        .submit(Command::Reply {
            id: 1,
            payload: vec![7],
        })
        .unwrap();
    assert_eq!(
        send_to(&mut server, &mut client),
        [Action::Deliver(SessionEvent::Reply {
            id: 1,
            payload: vec![7]
        })]
    );
    server
        .submit(Command::Fail {
            id: 3,
            code: 17,
            message: "failed".into(),
        })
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
        server.submit(Command::Notify(vec![9])).unwrap();
    }
    assert_eq!(
        server.submit(Command::Notify(vec![9])),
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
        server.handle(Event::FrameReceived(wrong_parity)),
        Err(SessionError::Protocol(_))
    ));
    let open = Frame::new(MessageType::PipeOpen, 1, b"one".to_vec()).unwrap();
    server.handle(Event::FrameReceived(open)).unwrap();
    let duplicate = Frame::new(MessageType::Call, 1, vec![]).unwrap();
    assert!(matches!(
        server.handle(Event::FrameReceived(duplicate)),
        Err(SessionError::Protocol(_))
    ));
    let id = server.submit(Command::Call(vec![])).unwrap().unwrap();
    assert_eq!(id, 2);
    let early = Frame::new(MessageType::Reply, id, vec![]).unwrap();
    assert!(matches!(
        server.handle(Event::FrameReceived(early)),
        Err(SessionError::Protocol(_))
    ));
    let pair = Frame::new(MessageType::Pair, 0, vec![7]).unwrap();
    assert!(matches!(
        server.handle(Event::FrameReceived(pair)),
        Err(SessionError::Protocol(_))
    ));
    let scope_error = Frame::new(MessageType::Error, 0, vec![0, 9, b'x']).unwrap();
    assert_eq!(
        server.handle(Event::FrameReceived(scope_error)),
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
        tx.submit(Command::Data {
            id,
            bytes: bytes.clone(),
        })
        .unwrap();
        assert_eq!(
            send_to(&mut tx, &mut rx),
            [Action::Deliver(SessionEvent::PipeData { id, bytes })]
        );
    }
    assert_eq!(total, INITIAL_PIPE_CREDIT as usize);
    assert_eq!(
        tx.submit(Command::Data { id, bytes: vec![1] }),
        Err(SessionError::QuotaExceeded)
    );
    let overdraw = Frame::new(MessageType::PipeData, id, vec![1]).unwrap();
    assert!(matches!(
        rx.handle(Event::FrameReceived(overdraw)),
        Err(SessionError::Protocol(_))
    ));
    rx.submit(Command::Consume { id, bytes: 1 }).unwrap();
    rx.submit(Command::Consume { id, bytes: 2 }).unwrap();
    let credit = rx.poll_outbound().unwrap();
    assert_eq!(credit.payload(), [0, 0, 0, 3]);
    tx.handle(Event::FrameReceived(credit)).unwrap();
    assert_eq!(tx.pipe_write_capacity(id), 3);
    tx.submit(Command::Data { id, bytes: vec![9] }).unwrap();
    tx.submit(Command::Fin(id)).unwrap();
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
    rx.submit(Command::Data { id, bytes: vec![6] }).unwrap();
    rx.submit(Command::Fin(id)).unwrap();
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
        core.submit(Command::Consume {
            id,
            bytes: consumed,
        })
        .unwrap();
        assert_eq!(core.poll_outbound(), None);
        assert!(matches!(
            core.submit(Command::Fin(id)),
            Err(SessionError::InvalidCommand(_))
        ));
    }
}

#[test]
fn rejects_credit_one_byte_above_the_exhausted_pipe_window() {
    let mut tx = Core::default();
    let mut rx = server();
    let id = open(&mut tx, &mut rx, "file");
    let mut sent = 0;
    while tx.pipe_write_capacity(id) != 0 {
        let bytes = vec![0; tx.pipe_write_capacity(id)];
        sent += bytes.len();
        tx.submit(Command::Data { id, bytes }).unwrap();
        send_to(&mut tx, &mut rx);
    }
    assert_eq!(sent, 512 * 1024);
    let overgrant = Frame::new(
        MessageType::PipeCredit,
        id,
        (INITIAL_PIPE_CREDIT + 1).to_be_bytes().to_vec(),
    )
    .unwrap();
    assert!(matches!(
        tx.handle(Event::FrameReceived(overgrant)),
        Err(SessionError::Protocol(_))
    ));
    assert_eq!(tx.pipe_write_capacity(id), 0);

    rx.submit(Command::Consume {
        id,
        bytes: INITIAL_PIPE_CREDIT,
    })
    .unwrap();
    send_to(&mut rx, &mut tx);
    assert_eq!(tx.pipe_write_capacity(id), MAX_PAYLOAD_LEN);
}

#[test]
fn control_priority_has_a_bound_and_ready_pipes_take_turns() {
    let mut client = Core::default();
    let mut server = server();
    let first = open(&mut client, &mut server, "first");
    let second = open(&mut client, &mut server, "second");
    for _ in 0..2 {
        for id in [first, second] {
            client.submit(Command::Data { id, bytes: vec![5] }).unwrap();
        }
    }
    for _ in 0..10 {
        client.submit(Command::Notify(vec![1])).unwrap();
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
        client.submit(Command::Open("extra".into())),
        Err(SessionError::QuotaExceeded)
    );
    let overflow = Frame::new(
        MessageType::PipeOpen,
        u64::try_from(2 * MAX_PIPES + 1).unwrap(),
        b"extra".to_vec(),
    )
    .unwrap();
    let Some(Action::SendFrame(refusal)) =
        server.handle_one(Event::FrameReceived(overflow)).unwrap()
    else {
        panic!("expected direct pipe rejection");
    };
    assert_eq!(refusal.message_type(), MessageType::PipeReject);
    let id = pipe_ids[0];
    client
        .submit(Command::Data {
            id,
            bytes: vec![0; MAX_PAYLOAD_LEN],
        })
        .unwrap();
    client
        .submit(Command::Reset {
            id,
            code: 7,
            message: "cancelled".into(),
        })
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
        .submit(Command::Open("unsent".into()))
        .unwrap()
        .unwrap();
    client
        .submit(Command::Reset {
            id,
            code: 7,
            message: String::new(),
        })
        .unwrap();
    assert_eq!(client.poll_outbound(), None);

    let id = client
        .submit(Command::Open("rejected".into()))
        .unwrap()
        .unwrap();
    assert!(matches!(
        send_to(&mut client, &mut server).as_slice(),
        [Action::Deliver(SessionEvent::PipeOpen { .. })]
    ));
    server
        .submit(Command::Reject {
            id,
            code: 8,
            message: String::new(),
        })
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
        .submit(Command::Call(b"delete file".to_vec()))
        .unwrap();
    before
        .submit(Command::Notify(b"write file".to_vec()))
        .unwrap();
    before.submit(Command::Data { id, bytes: vec![7] }).unwrap();
    assert_eq!(
        before.handle(Event::Disconnected),
        Ok(vec![Action::Deliver(SessionEvent::Disconnected)])
    );
    assert_eq!(before.poll_outbound(), None);
    assert_eq!(Core::new(before.route()).poll_outbound(), None);
}

#[test]
fn cancelled_queued_calls_release_slots_but_never_reuse_ids() {
    let mut core = server();
    for _ in 0..MAX_PENDING_CALLS * 2 {
        let id = core.submit(Command::Call(vec![1])).unwrap().unwrap();
        assert!(core.cancel_queued_call(id));
        assert!(core.poll_outbound().is_none());
    }
    let id = core.submit(Command::Call(Vec::new())).unwrap().unwrap();
    assert_eq!(core.poll_outbound().unwrap().request_id(), id);
    assert!(!core.cancel_queued_call(id));
    assert!(id > MAX_PENDING_CALLS as u64 * 2);
}
