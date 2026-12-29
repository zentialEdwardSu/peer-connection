//! Drop one physical test socket mid-transfer without touching the system radio.
use super::{BoxBluetoothStream, RfcommProvider, RfcommService, WindowsRfcomm};
use peer_platform::bluetooth::{BluetoothAddress, RfcommEndpoint, RfcommFuture, RfcommListener};
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const CUT_AFTER: usize = 320 * 1024;

#[derive(Default)]
struct Fault {
    interrupted: Option<Instant>,
    reaccepted: bool,
}

#[derive(Clone, Default)]
pub(super) struct Probe {
    native: WindowsRfcomm,
    fault: Arc<Mutex<Fault>>,
    download: bool,
}

impl Probe {
    pub(super) fn new(native: WindowsRfcomm, download: bool) -> Self {
        Self {
            native,
            download,
            ..Self::default()
        }
    }

    pub(super) fn reaccepted(&self) -> bool {
        self.fault.lock().is_ok_and(|f| f.reaccepted)
    }

    fn track(&self, socket: BoxBluetoothStream, direction: &str) -> io::Result<BoxBluetoothStream> {
        let mut state = self
            .fault
            .lock()
            .map_err(|_| io::Error::other("fault state"))?;
        if let Some(since) = state.interrupted {
            println!("{direction} elapsed_ms={}", since.elapsed().as_millis());
            state.reaccepted = true;
            return Ok(socket);
        }
        Ok(Box::new(Interrupt {
            socket: Some(socket),
            probe: self.clone(),
            bytes: 0,
        }))
    }
}

impl RfcommProvider for Probe {
    fn pairing_mode(&self) -> super::BluetoothPairingMode {
        self.native.pairing_mode()
    }

    fn listen(&self, service: RfcommService) -> RfcommFuture<'_, Box<dyn RfcommListener>> {
        Box::pin(async move {
            let inner = self.native.listen(service).await?;
            Ok(Box::new(Listener {
                inner,
                probe: self.clone(),
            }) as Box<dyn RfcommListener>)
        })
    }

    fn dial(&self, endpoint: RfcommEndpoint) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            let socket = self.native.dial(endpoint).await?;
            self.track(socket, "REDIALED")
        })
    }

    fn is_bonded(&self, address: BluetoothAddress) -> RfcommFuture<'_, bool> {
        self.native.is_bonded(address)
    }
}

struct Listener {
    inner: Box<dyn RfcommListener>,
    probe: Probe,
}

impl RfcommListener for Listener {
    fn local_address(&self) -> Option<BluetoothAddress> {
        self.inner.local_address()
    }
    fn service(&self) -> RfcommService {
        self.inner.service()
    }
    fn accept(&self) -> RfcommFuture<'_, BoxBluetoothStream> {
        Box::pin(async move {
            let socket = self.inner.accept().await?;
            self.probe.track(socket, "REACCEPTED")
        })
    }
}

struct Interrupt {
    socket: Option<BoxBluetoothStream>,
    probe: Probe,
    bytes: usize,
}

impl Interrupt {
    fn stream(&mut self) -> io::Result<Pin<&mut BoxBluetoothStream>> {
        self.socket
            .as_mut()
            .map(Pin::new)
            .ok_or(io::ErrorKind::ConnectionReset.into())
    }

    fn count(&mut self, n: usize) {
        self.bytes += n;
        if self.bytes >= CUT_AFTER {
            let mut state = self.probe.fault.lock().expect("probe");
            if state.interrupted.is_none() {
                state.interrupted = Some(Instant::now());
                let direction = if self.probe.download {
                    "windows_to_android"
                } else {
                    "android_to_windows"
                };
                println!("INTERRUPTED {direction} socket_bytes={}", self.bytes);
                drop(state);
                drop(self.socket.take());
            }
        }
    }
}

impl AsyncRead for Interrupt {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = dst.filled().len();
        let result = self.stream()?.poll_read(cx, dst);
        if !self.probe.download && result.is_ready() {
            self.count(dst.filled().len() - before);
        }
        result
    }
}

impl AsyncWrite for Interrupt {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.stream()?.poll_write(cx, data);
        if self.probe.download
            && let Poll::Ready(Ok(n)) = result
        {
            self.count(n);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream()?.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream()?.poll_shutdown(cx)
    }
}
