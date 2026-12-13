use demo_core::{Command, Config, Session, Update};
use peer_runtime::{Carrier, ConnectedPeer, PeerRuntime, TransportPolicy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, time::Duration};
use tokio::time::timeout;

async fn next(s: &mut Session) -> Update {
    loop {
        let u = timeout(Duration::from_secs(8), s.next())
            .await
            .unwrap()
            .unwrap();
        if !matches!(u, Update::Progress { .. }) {
            return u;
        }
    }
}
async fn request(p: &ConnectedPeer, v: Value) -> Value {
    let res = p.call(v.to_string().into_bytes()).await.unwrap();
    serde_json::from_slice(&res).unwrap()
}
async fn transfer(sender: &mut Session, receiver: &mut Session, path: &Path) {
    sender.command(Command::File(path.to_owned())).unwrap();
    let Update::Offer(offer) = next(receiver).await else {
        panic!("no offer")
    };
    receiver
        .command(Command::Text("during offer".into()))
        .unwrap();
    assert!(matches!(next(sender).await,Update::Text(s) if s=="during offer"));
    assert!(matches!(next(receiver).await, Update::Delivered(_)));
    receiver.command(Command::Accept(offer.id)).unwrap();
    let saved = next(receiver).await;
    let Update::Saved(dest) = saved else {
        panic!("receive {saved:?}")
    };
    assert_eq!(fs::read(dest).unwrap(), fs::read(path).unwrap());
    let sent = next(sender).await;
    assert!(matches!(sent, Update::Sent(_)), "{sent:?}");
}

async fn hostile(p: &ConnectedPeer, receiver: &mut Session, inbox: &Path) {
    let id = "00".repeat(16);
    let t = json!({"v":1,"op":"text.send","id":id,"body":"交接 🌊\n42"});
    for _ in 0..2 {
        assert_eq!(request(p, t.clone()).await["ok"], true)
    }
    assert!(matches!(next(receiver).await, Update::Text(_)));
    let mut changed = t;
    changed["body"] = "changed".into();
    assert_eq!(request(p, changed).await["error"], "conflict");
    assert!(p.open_pipe(&format!("demo.file.v1/{id}")).await.is_err());
    let before = fs::read_dir(inbox).unwrap().count();
    let rejected = json!({"v":1,"id":"ac".repeat(16),"op":"file.offer","kind":"pdf",
        "size":100,"name":"test.pdf","sha256":"1".repeat(64)});
    let (answer, ()) = tokio::join!(request(p, rejected.clone()), async {
        let Update::Offer(o) = next(receiver).await else {
            panic!("missing offer")
        };
        receiver.command(Command::Reject(o.id)).unwrap();
    });
    assert_eq!(answer["error"], "rejected");
    assert!(matches!(next(receiver).await, Update::TransferError(e) if e == "rejected"));
    assert_eq!(request(p, rejected).await["error"], "conflict");
    let status = request(p, json!({"v":1,"id":"ac".repeat(16),"op":"file.status"})).await;
    assert_eq!(status["error"], "rejected");
    // Abort a live stream after the receiver has written data. The control
    // channel must still serve status and the next offer on either carrier.
    let id = "ab".repeat(16);
    let offer = json!({"v":1,"id":id,"op":"file.offer","kind":"pdf",
        "size":131072,"name":"partial.pdf","sha256":"a".repeat(64)});
    let (answer, ()) = tokio::join!(request(p, offer), async {
        let Update::Offer(o) = next(receiver).await else {
            panic!("missing partial offer")
        };
        receiver.command(Command::Accept(o.id)).unwrap();
    });
    assert_eq!(answer["ok"], true);
    let mut pipe = p.open_pipe(&format!("demo.file.v1/{id}")).await.unwrap();
    let mut prefix = vec![b' '; 65536];
    prefix[..9].copy_from_slice(b"%PDF-1.7\n");
    pipe.write_all(&prefix).await.unwrap();
    assert!(matches!(receiver.next().await, Some(Update::Progress {bytes, ..}) if bytes>0));
    receiver.command(Command::Cancel).unwrap();
    assert!(matches!(next(receiver).await, Update::TransferError(e) if e=="cancelled"));
    drop(pipe);
    let status = request(p, json!({"v":1,"id":id,"op":"file.status"})).await;
    assert_eq!(status["state"], "cancelled");
    assert_eq!(fs::read_dir(inbox).unwrap().count(), before);
    for (idx, (bad, expected)) in [
        (&b"not a book"[..], "unsupported_file_type"),
        (&b"wrong digest"[..], "hash"),
        (&b"short"[..], "length"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("{:032x}", idx + 1);
        let hash = if idx == 1 {
            "f".repeat(64)
        } else {
            hex::encode(Sha256::digest(bad))
        };
        let offer = json!({"v":1,"id":id,"op":"file.offer","kind":"pdf","size":bad.len()+usize::from(idx==2),"name":"innocent.pdf","sha256":hash});
        let (answer, ()) = tokio::join!(request(p, offer.clone()), async {
            let Update::Offer(o) = next(receiver).await else {
                panic!("duplicate text or missing offer")
            };
            assert_eq!(request(p, offer.clone()).await["error"], "busy");
            receiver.command(Command::Accept(o.id)).unwrap();
        });
        assert_eq!(answer["ok"], true);
        let mut pipe = p.open_pipe(&format!("demo.file.v1/{id}")).await.unwrap();
        pipe.write_all(bad).await.unwrap();
        pipe.finish().await.unwrap();
        assert_eq!(pipe.read_into(&mut [0; 4]).await.unwrap(), 0);
        let v = request(p, json!({"v":1,"id":id,"op":"file.status"})).await;
        assert_eq!(v["state"], "failed");
        assert_eq!(v["error"], expected);
        assert!(matches!(next(receiver).await,Update::TransferError(e) if e==expected));
        assert_eq!(request(p, offer).await["error"], "conflict");
    }
    assert_eq!(fs::read_dir(inbox).unwrap().count(), before);
    for (name, reason) in [
        ("../x.pdf", "unsafe_name"),
        ("exploit.sh.pdf", "unsupported_file_type"),
    ] {
        let offer = json!({"v":1,"id":"e".repeat(32),"op":"file.offer","kind":"pdf","size":1,"name":name,"sha256":"1".repeat(64)});
        assert_eq!(request(p, offer).await["error"], reason);
    }
}

async fn scenario(quic: bool) {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let a = PeerRuntime::open(root.join("a")).unwrap();
    let b = PeerRuntime::open(root.join("b")).unwrap();
    let addr = "127.0.0.1:0".parse().unwrap();
    let mut host = b.host_quic(addr).await.unwrap();
    let invite = host.open_invitation().unwrap();
    let enrolled = a
        .client()
        .pair(host.local_addr(), invite.code())
        .await
        .unwrap();
    let accepted = host.accept().await.unwrap();
    enrolled.close();
    tokio::join!(enrolled.wait_closed(), accepted.wait_closed());
    let policy = if quic {
        TransportPolicy::QuicOnly
    } else {
        TransportPolicy::TcpOnly
    };
    let local = a
        .client()
        .connect_with_policy(host.local_addr(), b.peer_id(), policy)
        .await
        .unwrap();
    let remote = host.accept().await.unwrap();
    assert_eq!(
        local.control_route().carrier,
        if quic { Carrier::Quic } else { Carrier::Tcp }
    );
    let config = |central: bool| Config {
        platform: if central { "kindle" } else { "windows" }.into(),
        network: "lan".into(),
        central,
        nonce: [1, 2, 3, 4],
        remote: central.then(|| "windows".into()),
        inbox: root.join(if central { "kindle" } else { "windows" }),
        kindle: central,
        disrupted: false,
    };
    let (left, right) = tokio::join!(
        Session::start(local.clone(), config(true)),
        Session::start(remote, config(false))
    );
    let (mut left, mut right) = (left.unwrap(), right.unwrap());
    assert_eq!(right.remote(), "kindle");
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../protocol/book-v1");
    for k in ["pdf", "epub", "mobi", "azw3"] {
        let path = root.join(format!("世界.{k}"));
        fs::copy(samples.join(format!("{k}.bin")), &path).unwrap();
        transfer(&mut left, &mut right, &path).await;
        transfer(&mut right, &mut left, &path).await;
    }
    let pdf = root.join("世界.pdf");
    let mut data = fs::read(&pdf).unwrap();
    let at = data.windows(9).position(|w| w == b"startxref").unwrap();
    data.splice(at..at, std::iter::repeat_n(b'\n', 65537 - data.len()));
    fs::write(&pdf, data).unwrap();
    transfer(&mut left, &mut right, &pdf).await;
    transfer(&mut right, &mut left, &pdf).await;
    for dir in ["kindle", "windows"] {
        assert!(root.join(dir).join("世界 (1).pdf").exists());
        assert_eq!(
            fs::read(root.join(dir).join("世界.pdf")).unwrap(),
            fs::read(samples.join("pdf.bin")).unwrap()
        );
    }
    for cancel in [false, true] {
        left.command(Command::File(pdf.clone())).unwrap();
        let Update::Offer(o) = next(&mut right).await else {
            panic!()
        };
        if cancel {
            left.command(Command::Cancel).unwrap();
        } else {
            right.command(Command::Reject(o.id)).unwrap();
        }
        let expected = if cancel { "cancelled" } else { "rejected" };
        let err = next(&mut left).await;
        assert!(
            matches!(&err,Update::TransferError(e) if e==expected),
            "{err:?}"
        );
        assert!(matches!(next(&mut right).await,Update::TransferError(e) if e==expected));
    }
    fs::write(&pdf, "#!/bin/sh\n").unwrap();
    left.command(Command::File(pdf)).unwrap();
    assert!(matches!(next(&mut left).await,Update::TransferError(e) if e=="unsupported_file_type"));
    hostile(&local, &mut right, &root.join("windows")).await;
    tokio::join!(left.shutdown(), right.shutdown());
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_two_instances() {
    timeout(Duration::from_secs(60), scenario(false))
        .await
        .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_two_instances() {
    timeout(Duration::from_secs(60), scenario(true))
        .await
        .unwrap()
}
