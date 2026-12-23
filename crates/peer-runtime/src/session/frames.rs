//! Run the framed carrier and drain queued replies on a clean actor exit.
use crate::Error;
use peer_proto::{Decoder, Frame, MAX_FRAME_LEN, MAX_PAYLOAD_LEN, MessageType};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

const WRITE_BATCH_BYTES: usize = 128 * 1024;

pub(super) async fn run_io(
    read: impl AsyncRead + Unpin,
    write: impl AsyncWrite + Unpin,
    decoded: mpsc::Sender<Result<Frame, Error>>,
    to_write: mpsc::Receiver<Frame>,
    actor: impl Future<Output = Result<(), Error>>,
) -> Result<(), Error> {
    let writer = write_frames(write, to_write);
    tokio::pin!(writer);
    tokio::select! {
        result = actor => {
            result?;
            // The actor has dropped its sender. Finish any partially written batch.
            writer.await
        },
        result = &mut writer => result,
        () = read_frames(read, decoded) => unreachable!(),
    }
}

async fn read_frames(stream: impl AsyncRead + Unpin, incoming: mpsc::Sender<Result<Frame, Error>>) {
    if let Err(error) = decode_frames(stream, &incoming).await {
        let _ = incoming.send(Err(error)).await;
    }
    // Dropping the sender lets the actor drain the final decoded frames.
    drop(incoming);
    std::future::pending::<()>().await;
}

async fn decode_frames(
    mut stream: impl AsyncRead + Unpin,
    incoming: &mpsc::Sender<Result<Frame, Error>>,
) -> Result<(), Error> {
    let mut decoder = Decoder::new();
    let mut buffer = vec![0_u8; 32 * 1024];
    loop {
        let n = stream.read(&mut buffer).await?;
        if n == 0 {
            decoder.finish()?;
            return Ok(());
        }
        let mut remaining = &buffer[..n];
        while !remaining.is_empty() {
            if let Some(frame) = decoder.decode(&mut remaining)? {
                incoming
                    .send(Ok(frame))
                    .await
                    .map_err(|_| Error::Disconnected)?;
            }
        }
    }
}

pub(super) async fn write_frames(
    mut stream: impl AsyncWrite + Unpin,
    mut outgoing: mpsc::Receiver<Frame>,
) -> Result<(), Error> {
    let mut bytes = Vec::with_capacity(WRITE_BATCH_BYTES);
    let mut next = None;
    loop {
        let frame = if let Some(frame) = next.take() {
            frame
        } else if let Some(frame) = outgoing.recv().await {
            frame
        } else {
            return Ok(());
        };
        let mut bulk = frame.message_type() == MessageType::PipeData;
        frame.encode_into(&mut bytes);
        while bulk && bytes.len() < WRITE_BATCH_BYTES {
            let Ok(frame) = outgoing.try_recv() else {
                break;
            };
            let frame_len = MAX_FRAME_LEN - MAX_PAYLOAD_LEN + frame.payload().len();
            if bytes.len() + frame_len > WRITE_BATCH_BYTES {
                next = Some(frame);
                break;
            }
            bulk = frame.message_type() == MessageType::PipeData;
            frame.encode_into(&mut bytes);
        }
        stream.write_all(&bytes).await?;
        stream.flush().await?;
        bytes.clear();
    }
}
