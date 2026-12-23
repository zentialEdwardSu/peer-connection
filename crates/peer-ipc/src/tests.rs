use std::{fs, io::ErrorKind};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

#[cfg(unix)]
fn fixture() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

#[cfg(windows)]
fn fixture() -> tempfile::TempDir {
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    fs::create_dir_all(&target).unwrap();
    tempfile::tempdir_in(target.canonicalize().unwrap()).unwrap()
}

async fn raw(client: &Client) -> Stream {
    #[cfg(unix)]
    let stream = Stream::connect(&client.address).await;
    #[cfg(windows)]
    let stream = open_pipe(client.address).await;
    stream.unwrap()
}

async fn rejects(server: &Server, kind: ErrorKind) {
    let result = server.accept().await.unwrap().request().await;
    assert_eq!(result.err().unwrap().kind(), kind);
}

#[tokio::test]
async fn authenticated_overload_preserves_management_capacity() {
    let state = fixture();
    let server = Server::bind_compact(state.path()).unwrap();
    let _busy = server
        .operations
        .clone()
        .try_acquire_many_owned(u32::try_from(server.operations.available_permits()).unwrap())
        .unwrap();
    let data = Client::from_state_dir(state.path(), Role::Data).unwrap();
    let (response, ()) = tokio::join!(
        data.call(Command::Pipe, &[]),
        rejects(&server, ErrorKind::WouldBlock)
    );
    assert!(matches!(response.unwrap(), Response::Error(message) if message == "capacity"));
    for command in [Command::Unpair, Command::HotspotStop, Command::Shutdown] {
        let client = Client::from_state_dir(state.path(), command.role()).unwrap();
        let serve = async {
            let request = server.accept().await.unwrap().request().await.unwrap();
            assert_eq!(request.command, command);
            request.reply(Response::Ok(vec![])).await.unwrap();
        };
        let (response, ()) = tokio::join!(client.call(command, &[]), serve);
        assert!(matches!(response.unwrap(), Response::Ok(_)));
    }
}

#[tokio::test]
async fn all_roles_round_trip_and_admission_is_single_instance() {
    let state = fixture();
    let server = Server::bind(state.path()).unwrap();
    assert!(Server::bind(state.path()).is_err());

    let operations = [
        (Role::Read, Command::Probe),
        (Role::Manage, Command::Unpair),
        (Role::Data, Command::Pipe),
    ];
    for (role, command) in operations {
        let client =
            Client::from_credential_file(&Client::credential_path(state.path(), role), role)
                .unwrap();
        let body = vec![7; MAX_BODY];
        let serve = async {
            let request = server.accept().await.unwrap().request().await.unwrap();
            assert_eq!(request.command, command);
            assert_eq!(request.body, body);
            request.reply(Response::Ok(vec![42])).await.unwrap();
        };
        let (response, ()) = tokio::join!(client.call(command, &body), serve);
        assert!(matches!(response.unwrap(), Response::Ok(result) if result == [42]));
    }

    // Restarting the daemon rotates credentials independently for all domains.
    let previous_credentials: Vec<_> = Role::ALL
        .into_iter()
        .map(|role| fs::read(Client::credential_path(state.path(), role)).unwrap())
        .collect();
    drop(server);
    let server = Server::bind(state.path()).unwrap();
    for (role, old) in Role::ALL.into_iter().zip(previous_credentials) {
        let new = fs::read(Client::credential_path(state.path(), role)).unwrap();
        assert!(old != new);
    }
    drop(server);
}

#[tokio::test]
async fn wrong_roles_keys_and_versions_never_deliver_requests() {
    let state = fixture();
    let server = Server::bind(state.path()).unwrap();
    let read = Client::from_state_dir(state.path(), Role::Read).unwrap();
    assert_eq!(
        read.call(Command::Unpair, &[]).await.err().unwrap().kind(),
        ErrorKind::PermissionDenied
    );

    let wrong_role = async {
        let mut stream = raw(&read).await;
        // Bypass the public Client role check and send a valid, forbidden request.
        let _ = wire::send_request(&mut stream, &read.key, Role::Read, Command::Unpair, &[]).await;
    };
    tokio::join!(wrong_role, rejects(&server, ErrorKind::PermissionDenied));

    let wrong_proof = async {
        let mut stream = raw(&read).await;
        let mut hello = [0; 39];
        hello[..4].copy_from_slice(b"PCIP");
        hello[4..6].copy_from_slice(&VERSION.to_be_bytes());
        hello[6] = Role::Manage as u8;
        stream.write_all(&hello).await.unwrap();
        stream.read_exact(&mut [0; 64]).await.unwrap();
        stream.write_all(&[0; 32]).await.unwrap();
    };
    tokio::join!(wrong_proof, rejects(&server, ErrorKind::PermissionDenied));

    let wrong_version = async {
        let mut stream = raw(&read).await;
        let mut hello = [0; 39];
        hello[..4].copy_from_slice(b"PCIP");
        hello[4..6].copy_from_slice(&(VERSION + 1).to_be_bytes());
        stream.write_all(&hello).await.unwrap();
    };
    tokio::join!(wrong_version, rejects(&server, ErrorKind::InvalidData));
}

#[tokio::test]
async fn stalled_client_does_not_block_others() {
    let state = fixture();
    let server = Server::bind(state.path()).unwrap();
    let client = Client::from_state_dir(state.path(), Role::Read).unwrap();
    let mut stalled = raw(&client).await;
    stalled.write_all(b"P").await.unwrap();
    let mut wait = server.accept().await.unwrap();

    let reply = async {
        let request = server.accept().await.unwrap().request().await.unwrap();
        request
            .reply(Response::Error("test".to_owned()))
            .await
            .unwrap();
    };
    let (response, ()) = tokio::join!(client.call(Command::Probe, &[]), reply);
    assert!(matches!(response.unwrap(), Response::Error(message) if message == "test"));

    tokio::time::pause();
    wait.deadline = Instant::now() + Duration::from_millis(1);
    tokio::time::advance(Duration::from_millis(2)).await;
    assert_eq!(
        wait.request().await.err().unwrap().kind(),
        ErrorKind::TimedOut
    );
}

#[test]
fn public_directory_and_files_are_rejected_and_private_creation_never_clobbers() {
    let state = fixture();
    let private = state.path().join("private");
    ensure_private_dir(&private).unwrap();

    let path = private.join("invite");
    for bad in ["foo/", "bar/.", "."] {
        assert_eq!(
            crate::check_private_output(Path::new(bad))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    #[cfg(windows)]
    assert!(crate::check_private_output(Path::new("foo\\")).is_err());
    crate::check_private_output(&path).unwrap();
    assert!(!path.exists());
    assert!(crate::check_private_output(&path.join("absent")).is_err());
    write_private_new(&path, b"preserved").unwrap();
    assert_eq!(
        crate::check_private_output(&path).unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), b"preserved");
    assert_eq!(
        write_private_new(&path, b"changed").unwrap_err().kind(),
        ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), b"preserved");

    let insecure = state.path().join("insecure");
    fs::create_dir(&insecure).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&insecure, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(
        ensure_private_dir(&insecure).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
}

#[cfg(unix)]
#[tokio::test]
async fn private_state_requires_a_trusted_ancestor_and_mode_0700() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = fixture();
    let parent = fixture.path().canonicalize().unwrap().join("persistent");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o2775)).unwrap();
    let state = parent.join("state");
    assert_eq!(
        ensure_private_dir(&state).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    assert!(!state.exists());

    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    ensure_private_dir(&state).unwrap();
    let server = Server::bind(&state).unwrap();
    assert_eq!(
        fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(Client::from_state_dir(&state, Role::Read).is_ok());

    fs::set_permissions(&parent, fs::Permissions::from_mode(0o2775)).unwrap();
    assert_eq!(
        Client::from_state_dir(&state, Role::Read)
            .err()
            .unwrap()
            .kind(),
        ErrorKind::PermissionDenied
    );
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        ensure_private_dir(&state).unwrap_err().kind(),
        ErrorKind::PermissionDenied
    );
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    drop(server);
}

#[tokio::test]
async fn oversized_unknown_truncated_and_tampered_frames_are_rejected() {
    let state = fixture();
    let server = Server::bind(state.path()).unwrap();
    let read = Client::from_state_dir(state.path(), Role::Read).unwrap();

    let oversized = async {
        let mut stream = raw(&read).await;
        wire::client_handshake(&mut stream, &read.key, Role::Read)
            .await
            .unwrap();
        stream
            .write_all(&[Command::Probe as u8, 255, 255, 255, 255])
            .await
            .unwrap();
        // Hold the connection open so rejecting the frame requires inspecting the bound.
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
    };
    tokio::join!(oversized, rejects(&server, ErrorKind::InvalidData));

    let unknown = async {
        let mut stream = raw(&read).await;
        wire::client_handshake(&mut stream, &read.key, Role::Read)
            .await
            .unwrap();
        stream.write_all(&[255, 0, 0, 0, 0]).await.unwrap();
    };
    tokio::join!(unknown, rejects(&server, ErrorKind::InvalidData));

    let truncated = async {
        let mut stream = raw(&read).await;
        wire::client_handshake(&mut stream, &read.key, Role::Read)
            .await
            .unwrap();
        stream
            .write_all(&[Command::Probe as u8, 0, 0, 0, 1])
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    };
    tokio::join!(truncated, rejects(&server, ErrorKind::UnexpectedEof));

    let tampered = async {
        let mut stream = raw(&read).await;
        wire::client_handshake(&mut stream, &read.key, Role::Read)
            .await
            .unwrap();
        stream
            .write_all(&[Command::Probe as u8, 0, 0, 0, 1, 7])
            .await
            .unwrap();
        stream.write_all(&[0; 32]).await.unwrap();
    };
    tokio::join!(tampered, rejects(&server, ErrorKind::PermissionDenied));
}

#[tokio::test]
async fn credential_from_other_domain_cannot_impersonate_either_endpoint() {
    let state = fixture();
    let server = Server::bind(state.path()).unwrap();
    let read_file = Client::credential_path(state.path(), Role::Read);
    let mislabeled = Client::from_credential_file(&read_file, Role::Manage).unwrap();
    let (response, ()) = tokio::join!(
        mislabeled.call(Command::Unpair, &[]),
        rejects(&server, ErrorKind::UnexpectedEof)
    );
    assert_eq!(response.err().unwrap().kind(), ErrorKind::PermissionDenied);

    // The expected role file is the only credential the read client needs.
    fs::remove_file(Client::credential_path(state.path(), Role::Manage)).unwrap();
    fs::remove_file(Client::credential_path(state.path(), Role::Data)).unwrap();
    assert!(Client::from_state_dir(state.path(), Role::Read).is_ok());
}

#[tokio::test]
async fn rejects_files_with_a_broader_access_policy() {
    let state = fixture();
    let server = Server::bind(state.path()).unwrap();
    let path = Client::credential_path(state.path(), Role::Read);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        use std::process::{Command as Process, Stdio};
        let helper =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/icacls.exe");
        let status = Process::new(helper)
            .arg(&path)
            .args(["/grant", "*S-1-1-0:(R)"])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
    assert_eq!(
        Client::from_state_dir(state.path(), Role::Read)
            .err()
            .unwrap()
            .kind(),
        ErrorKind::PermissionDenied
    );
    drop(server);
}
