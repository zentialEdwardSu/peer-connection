//! Deterministic, synchronous handling of V5 session events.

#![forbid(unsafe_code)]

use std::{fmt, time::Duration};

use peer_proto::{Frame, MessageType};

/// Input delivered to the session core by its owner.
#[derive(Debug, Eq, PartialEq)]
pub enum Event {
    /// One decoded frame from the peer.
    FrameReceived(Frame),
}

/// Output for the owner to execute.
#[derive(Debug, Eq, PartialEq)]
pub enum Action {
    /// Send this frame to the peer.
    SendFrame(Frame),
}

/// An event timestamp was earlier than the last accepted timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockRegression {
    /// The last accepted timestamp.
    pub previous: Duration,
    /// The timestamp supplied with the rejected event.
    pub current: Duration,
}

impl fmt::Display for ClockRegression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "session clock moved backwards from {:?} to {:?}",
            self.previous, self.current
        )
    }
}

impl std::error::Error for ClockRegression {}

/// A session driven synchronously by one owner and an explicit clock.
#[derive(Debug, Default)]
pub struct Core {
    last_tick: Duration,
}

impl Core {
    /// Handles a decoded event and returns at most one action in WP0.
    ///
    /// `now` is elapsed time on the owner's virtual monotonic clock. Repeated
    /// timestamps are allowed.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRegression`] if `now` precedes the last accepted timestamp.
    /// A rejected event leaves the session state unchanged.
    pub fn handle(&mut self, event: Event, now: Duration) -> Result<Vec<Action>, ClockRegression> {
        if now < self.last_tick {
            return Err(ClockRegression {
                previous: self.last_tick,
                current: now,
            });
        }
        self.last_tick = now;

        let Event::FrameReceived(mut frame) = event;
        match frame.message_type {
            MessageType::Ping => {
                frame.message_type = MessageType::Pong;
                Ok(vec![Action::SendFrame(frame)])
            }
            MessageType::Pong => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echoes_request_id_and_payload_and_accepts_equal_ticks() {
        let mut core = Core::default();
        let now = Duration::from_millis(30);
        let request_id = u64::MAX;
        let request = Frame::new(MessageType::Ping, request_id, vec![0xA5]).unwrap();
        let reply = Frame::new(MessageType::Pong, request_id, vec![0xA5]).unwrap();
        assert_eq!(
            core.handle(Event::FrameReceived(request), now),
            Ok(vec![Action::SendFrame(reply.clone())])
        );
        assert_eq!(core.handle(Event::FrameReceived(reply), now), Ok(vec![]));
    }

    #[test]
    fn rejects_regressing_ticks_without_rewinding_the_clock() {
        let mut core = Core::default();
        let pong = Frame::new(MessageType::Pong, 0, vec![]).unwrap();
        let previous = Duration::from_millis(30);
        assert_eq!(
            core.handle(Event::FrameReceived(pong.clone()), previous),
            Ok(vec![])
        );

        for millis in [10, 20] {
            let current = Duration::from_millis(millis);
            assert_eq!(
                core.handle(Event::FrameReceived(pong.clone()), current),
                Err(ClockRegression { previous, current })
            );
        }
    }
}
