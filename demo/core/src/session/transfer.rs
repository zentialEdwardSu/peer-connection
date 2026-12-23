use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

impl App {
    pub(super) fn incoming(
        self: &Arc<Self>,
        v: Value,
        id: &str,
        jobs: &mut JoinSet<bool>,
        violations: &mut u8,
    ) -> std::result::Result<Value, oneshot::Receiver<Value>> {
        let mut l = self.ledger();
        let op = v["op"].as_str().unwrap();
        match op {
            "file.status" | "file.cancel" => return Ok(l.status(id, op == "file.cancel")),
            "file.offer" => {}
            _ => {
                *violations += 1;
                return Ok(wire::fail(id, wire::BAD));
            }
        }
        if l.find(id).is_some() {
            return Ok(wire::fail(id, "conflict"));
        }
        if let Some(s) = l.active.as_ref().filter(|s| s.id == id) {
            let same = s.offer.as_ref().is_some_and(|o| {
                serde_json::from_value::<Offer>(v.clone()).ok().as_ref() == Some(o)
            });
            return Ok(wire::fail(id, if same { "busy" } else { "conflict" }));
        }
        let offer: Offer = serde_json::from_value(v).expect("validated offer");
        // The peer cannot bypass the reader policy by declaring a generic kind.
        if let Err(e) =
            book::check_offer(&offer.name, &offer.kind, offer.size, self.c.kindle_route())
        {
            return Ok(wire::fail(id, e));
        }
        let (ask, decision) = oneshot::channel();
        let (mut cancel, commit) = match l.reserve(id, Some(offer.clone()), Some(ask)) {
            Ok(x) => x,
            Err(e) => return Ok(wire::fail(id, e)),
        };
        let (answer, rx) = oneshot::channel();
        let app = self.clone();
        self.update(Update::Offer(offer.clone()));
        jobs.spawn(async move {
            let mut answer = Some(answer);
            let mut pipe = None;
            let mut stage = None;
            let result = tokio::select! {
                biased;
                _ = cancel.changed() => Err("cancelled"),
                r = app.receive(&offer, decision, &mut answer, &mut pipe, &mut stage) => r,
            };
            let mut result = match result {
                Ok(()) => {
                    let conf = app.c.clone();
                    let offered = offer.clone();
                    let guard = commit.clone();
                    // Once verification begins the commit guard serializes cancel vs. publication.
                    let tmp = stage.take().unwrap();
                    tokio::task::spawn_blocking(move || {
                        storage::publish(tmp, &conf, &offered, &guard)
                    })
                    .await
                    .unwrap_or(Err("io"))
                }
                Err(e) => Err(e),
            };
            if result.is_err() && commit.check().is_err() {
                result = Err("cancelled");
            }
            drop(stage.take());
            {
                let mut ledger = app.ledger();
                ledger.active.take();
                let status = terminal(&offer, result.as_ref().map(|_| ()).map_err(|e| *e));
                ledger.record(&offer.id, status);
                // Queue the terminal event before a new offer can claim this slot.
                match result {
                    Ok(path) => app.update(Update::Saved(path)),
                    Err(e) => {
                        if let Some(tx) = answer {
                            let _ = tx.send(wire::fail(&offer.id, e));
                        }
                        app.update(Update::TransferError(e.into()));
                    }
                }
            }
            if let Some(mut p) = pipe {
                let _ = timeout(30 * SECOND, p.finish()).await;
            }
            false
        });
        Err(rx)
    }

    pub(super) fn command(self: &Arc<Self>, cmd: Command, jobs: &mut JoinSet<bool>) -> Result<()> {
        let app = self.clone();
        let mut l = self.ledger();
        match cmd {
            Command::Accept(ref id) | Command::Reject(ref id) => {
                let tx = l
                    .active
                    .as_mut()
                    .filter(|s| s.id == *id)
                    .and_then(|s| s.decision.take())
                    .ok_or("unknown_id")?;
                tx.send(matches!(cmd, Command::Accept(_)))
                    .map_err(|_| "expired")?;
            }
            Command::Cancel => {
                let s = l.active.as_ref().ok_or("unknown_id")?;
                if *s.cancel.borrow() {
                    return Ok(());
                }
                if s.commit.cancel().is_some() {
                    return Ok(());
                }
                s.cancel.send_replace(true);
                let id = s.id.clone();
                if s.offer.is_some() {
                    jobs.spawn(async move {
                        let _ = rpc(&app.peer, json!({"v":2,"op":"file.cancel","id":id}), 5).await;
                        false
                    });
                }
            }
            source => {
                let id = wire::hex_id();
                let (mut cancel, _) = l.reserve(&id, None, None)?;
                jobs.spawn(async move {
                    let mut offered = None;
                    let result = tokio::select! {
                        biased;
                        _ = cancel.changed() => Err("cancelled"),
                        r = app.send(source, &id, &mut offered) => r,
                    };
                    let result = match (result, &offered) {
                        (
                            Err(e @ ("cancelled" | "expired" | "io" | "length" | "hash")),
                            Some(o),
                        ) => {
                            let cancel = json!({"v":2,"op":"file.cancel","id":id});
                            match rpc(&app.peer, cancel, 5).await {
                                Ok(v) if saved(&v, o) => Err("saved_with_teardown_error"),
                                Ok(v) if v["state"] == "failed" => {
                                    Err(wire::error(&v).unwrap_or("io"))
                                }
                                Ok(_) => Err(e),
                                Err(_) => Err("outcome_unknown"),
                            }
                        }
                        _ => result,
                    };
                    {
                        let mut l = app.ledger();
                        l.active.take();
                        l.record(&id, Value::Null);
                        match result {
                            Ok(()) => app.update(Update::Sent(offered.unwrap().name)),
                            Err(e) => app.update(Update::TransferError(e.into())),
                        }
                    }
                    false
                });
            }
        }
        Ok(())
    }

    async fn send(&self, source: Command, id: &str, offered: &mut Option<Offer>) -> Result<()> {
        let kindle = self.c.kindle_route();
        let (file, mut o) = tokio::task::spawn_blocking(move || {
            let (name, mut f) = match source {
                Command::File(p) => storage::source(&p)?,
                Command::Handle(name, f) => (name, f),
                _ => unreachable!(),
            };
            let offer = book::validate_for(&name, &mut f, kindle)?;
            Ok::<_, &'static str>((f, offer))
        })
        .await
        .map_err(|_| "io")??;
        o.id = id.into();
        self.ledger().active.as_mut().unwrap().size = o.size;
        *offered = Some(o.clone());
        let mut v = serde_json::to_value(&o).unwrap();
        v["v"] = 2.into();
        v["op"] = "file.offer".into();
        rpc(&self.peer, v, 70).await?;
        let mut pipe = step(15, self.peer.open_pipe(&format!("{PIPE}{id}"))).await?;
        let mut buf = vec![0; book::CHUNK];
        let mut file = tokio::fs::File::from_std(file);
        let mut n = 0;
        let mut digest = Sha256::new();
        loop {
            let bytes = step(30, file.read(&mut buf)).await?;
            if bytes == 0 {
                break;
            }
            n += bytes as u64;
            if n > o.size {
                return Err("length");
            }
            digest.update(&buf[..bytes]);
            step(30, pipe.write_all(&buf[..bytes])).await?;
        }
        if n != o.size {
            return Err("length");
        }
        if hex::encode(digest.finalize()) != o.sha256 {
            return Err("hash");
        }
        step(30, pipe.finish()).await?;
        if step(verification_timeout(o.size), pipe.read_into(&mut buf)).await? != 0 {
            return Err("mismatch");
        }
        timeout(30 * SECOND, async {
            loop {
                let v = rpc(&self.peer, json!({"v":2,"op":"file.status","id":id}), 5).await?;
                match v["state"].as_str() {
                    Some("saved") if saved(&v, &o) => return Ok(()),
                    Some("failed") => return Err(wire::error(&v)?),
                    Some("cancelled") => return Err("cancelled"),
                    Some("verifying" | "receiving") => tokio::time::sleep(SECOND).await,
                    _ => return Err("mismatch"),
                }
            }
        })
        .await
        .map_err(|_| "expired")?
    }

    async fn receive(
        &self,
        o: &Offer,
        decision: oneshot::Receiver<bool>,
        answer: &mut Option<oneshot::Sender<Value>>,
        pipe: &mut Option<peer_runtime::Pipe>,
        stage: &mut Option<tempfile::NamedTempFile>,
    ) -> Result<()> {
        if !step(60, decision).await? {
            return Err("rejected");
        }
        let (c, offer) = (self.c.clone(), o.clone());
        let (tmp, file) = tokio::task::spawn_blocking(move || {
            let f = storage::stage(&c, &offer)?;
            let handle = f.as_file().try_clone().map_err(|_| "io")?;
            Ok::<_, &'static str>((f, handle))
        })
        .await
        .map_err(|_| "io")??;
        *stage = Some(tmp);
        let (tx, rx) = oneshot::channel();
        self.ledger().active.as_mut().unwrap().pipe = Some(tx);
        answer
            .take()
            .unwrap()
            .send(wire::ok(&o.id))
            .map_err(|_| "io")?;
        *pipe = Some(step(15, step(15, rx).await?.accept()).await?);
        let stream = pipe.as_mut().unwrap();
        let mut file = tokio::fs::File::from_std(file);
        let mut buf = vec![0; book::CHUNK];
        let mut n = 0;
        let mut digest = Sha256::new();
        let mut prefix = Vec::new();
        let mut progress = None;
        loop {
            let bytes = step(30, stream.read_into(&mut buf)).await?;
            if bytes == 0 {
                break;
            }
            n += bytes as u64;
            if n > o.size {
                return Err("length");
            }
            if prefix.len() < 78 {
                prefix.extend_from_slice(&buf[..bytes.min(78 - prefix.len())]);
                if prefix.len() == 78 {
                    book::header(&o.kind, &prefix)?;
                }
            }
            digest.update(&buf[..bytes]);
            step(30, file.write_all(&buf[..bytes])).await?;
            if progress.is_none_or(|p: Instant| p.elapsed() >= Duration::from_millis(500)) {
                progress = Some(Instant::now());
                let _ = self.tx.try_send(Update::Progress {
                    id: o.id.clone(),
                    bytes: n,
                    size: o.size,
                });
                let message = json!({"v":2,"op":"file.progress","id":o.id,"bytes":n});
                let _ = timeout(SECOND, self.peer.notify(message.to_string().into_bytes())).await;
            }
        }
        if n != o.size {
            return Err("length");
        }
        if hex::encode(digest.finalize()) != o.sha256 {
            return Err("hash");
        }
        step(30, file.flush()).await?;
        self.ledger().active.as_mut().unwrap().verifying = true;
        Ok(())
    }
}
async fn step<T, E>(limit: u32, f: impl Future<Output = std::result::Result<T, E>>) -> Result<T> {
    timeout(limit * SECOND, f)
        .await
        .map_err(|_| "expired")?
        .map_err(|_| "io")
}
// The peer verifies and may copy the file again before acknowledging FIN.
// Only bound this final phase. Active transfers already have per-I/O timeouts.
fn verification_timeout(size: u64) -> u32 {
    30 + (size / (2 * 1024 * 1024)).min(3600) as u32
}

fn saved(v: &Value, o: &Offer) -> bool {
    v["state"] == "saved" && v["size"] == o.size && v["sha256"] == o.sha256
}
