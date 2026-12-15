//! End-to-end tests: the real server on 127.0.0.1 with a russh client doing
//! password login, SFTP upload and download, SCP upload and download, and
//! a clean stop.

use super::*;
use russh::client;
use russh_sftp::client::SftpSession;
use std::path::Path;
use tokio::io::AsyncWriteExt;

struct AnyKey;

impl client::Handler for AnyKey {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

struct Running {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    events: Arc<Mutex<Vec<SftpdEvent>>>,
}

fn temp_root(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("omnipacket_sftpd_e2e_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::canonicalize(&d).unwrap()
}

fn start(root: &Path, mode: AccessMode, max_sessions: usize) -> Running {
    let settings = Settings {
        root: root.to_path_buf(),
        mode,
        max_file_size: 1 << 20,
        user: "backup".into(),
        password: Zeroizing::new("s3cret-pass".into()),
        idle_timeout: Duration::from_secs(30),
        session_limit: None,
        max_sessions,
    };
    let key =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let mut cfg = server::ssh_config(&settings, key);
    cfg.auth_rejection_time = Duration::from_millis(10);
    let listeners = bind_all(&[0], Some(IpAddr::V4(Ipv4Addr::LOCALHOST))).unwrap();
    let addr = listeners[0].local_addr().unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let ev = events.clone();
    let shared = Arc::new(Shared::new(
        settings,
        Arc::new(move |e| ev.lock().unwrap().push(e)),
    ));
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server::serve(listeners, Arc::new(cfg), shared, rx));
    Running {
        addr,
        stop,
        task,
        events,
    }
}

async fn connect(addr: SocketAddr) -> client::Handle<AnyKey> {
    let cfg = Arc::new(client::Config::default());
    client::connect(cfg, addr, AnyKey).await.unwrap()
}

async fn login(addr: SocketAddr) -> client::Handle<AnyKey> {
    let mut h = connect(addr).await;
    let ok = h
        .authenticate_password("backup", "s3cret-pass")
        .await
        .unwrap();
    assert!(ok.success());
    h
}

/// Upload like `sftp put`: create (truncate), write, close.
async fn put(
    s: &SftpSession,
    path: &str,
    data: &[u8],
) -> Result<(), russh_sftp::client::error::Error> {
    let mut f = s.create(path).await?;
    f.write_all(data).await?;
    f.close().await?;
    Ok(())
}

async fn sftp(h: &client::Handle<AnyKey>) -> SftpSession {
    let ch = h.channel_open_session().await.unwrap();
    ch.request_subsystem(true, "sftp").await.unwrap();
    SftpSession::new(ch.into_stream()).await.unwrap()
}

#[tokio::test]
async fn sftp_upload_download_and_stop() {
    let root = temp_root("sftp");
    std::fs::write(root.join("fw.bin"), b"image bytes").unwrap();
    let srv = start(&root, AccessMode::ReadWrite, 4);

    // Wrong password first.
    let mut bad = connect(srv.addr).await;
    assert!(
        !bad.authenticate_password("backup", "nope")
            .await
            .unwrap()
            .success()
    );

    let h = login(srv.addr).await;
    let s = sftp(&h).await;
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    put(&s, "/configs.tar", &data).await.unwrap();
    assert_eq!(std::fs::read(root.join("configs.tar")).unwrap(), data);
    assert_eq!(s.read("/configs.tar").await.unwrap(), data);
    assert_eq!(s.read("fw.bin").await.unwrap(), b"image bytes");
    let names: Vec<String> = s
        .read_dir("/")
        .await
        .unwrap()
        .map(|e| e.file_name())
        .collect();
    assert!(names.contains(&"fw.bin".to_string()), "{names:?}");
    // Escapes and oversize uploads are refused.
    assert!(s.read("/../etc/passwd").await.is_err());
    assert!(
        put(&s, "/big.bin", &vec![0u8; (1 << 20) + 1])
            .await
            .is_err()
    );
    assert!(!root.join("big.bin").exists());
    assert_eq!(s.canonicalize("/a/../..").await.unwrap(), "/");
    s.create_dir("/sub").await.unwrap();
    s.rename("/configs.tar", "/sub/c.tar").await.unwrap();
    s.remove_file("/sub/c.tar").await.unwrap();
    assert!(!root.join("sub/c.tar").exists());

    // Stop closes the session and returns.
    srv.stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), srv.task)
        .await
        .expect("server did not stop")
        .unwrap();
    assert!(s.read("fw.bin").await.is_err());

    let ev = srv.events.lock().unwrap();
    assert!(
        ev.iter()
            .any(|e| matches!(e, SftpdEvent::Auth { ok: false, .. }))
    );
    assert!(
        ev.iter()
            .any(|e| matches!(e, SftpdEvent::Auth { ok: true, .. }))
    );
    let ok_ends = ev
        .iter()
        .filter(|e| matches!(e, SftpdEvent::TransferEnd { ok: true, .. }))
        .count();
    assert!(ok_ends >= 3, "{ev:?}");
    assert!(
        ev.iter()
            .any(|e| matches!(e, SftpdEvent::TransferEnd { ok: false, message, .. } if message.contains("limit")))
    );
    drop(ev);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn read_only_refuses_uploads() {
    let root = temp_root("ro");
    let srv = start(&root, AccessMode::ReadOnly, 4);
    let h = login(srv.addr).await;
    let s = sftp(&h).await;
    assert!(put(&s, "/x.cfg", b"data").await.is_err());
    assert!(s.create_dir("/d").await.is_err());
    assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
    srv.stop.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), srv.task).await;
    let _ = std::fs::remove_dir_all(&root);
}

/// Run `scp` over an exec channel with scripted client bytes, returning the
/// server's output and exit status.
async fn scp_exec(
    h: &client::Handle<AnyKey>,
    cmd: &str,
    script: &[&[u8]],
) -> (Vec<u8>, Option<u32>) {
    let mut ch = h.channel_open_session().await.unwrap();
    ch.exec(true, cmd).await.unwrap();
    let mut out = Vec::new();
    let mut status = None;
    let mut steps = script.iter();
    // Send each step after the server has said something.
    loop {
        let Some(msg) = tokio::time::timeout(Duration::from_secs(10), ch.wait())
            .await
            .expect("scp timed out")
        else {
            break;
        };
        match msg {
            russh::ChannelMsg::Data { data } => {
                out.extend_from_slice(&data);
                if let Some(step) = steps.next() {
                    ch.data_bytes(step.to_vec()).await.unwrap();
                    if steps.len() == 0 {
                        ch.eof().await.unwrap();
                    }
                }
            }
            russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
    (out, status)
}

#[tokio::test]
async fn scp_upload_and_download() {
    let root = temp_root("scp");
    std::fs::write(root.join("image.bin"), b"0123456789").unwrap();
    let srv = start(&root, AccessMode::ReadWrite, 4);
    let h = login(srv.addr).await;

    // Upload: server says ready, we send the header, then data + \0.
    let (out, status) = scp_exec(&h, "scp -t /", &[b"C0644 4 running.cfg\n", b"conf\0"]).await;
    assert_eq!(status, Some(0), "{out:?}");
    assert_eq!(std::fs::read(root.join("running.cfg")).unwrap(), b"conf");

    // Download: we start with \0, ack the header, ack the data.
    let mut ch = h.channel_open_session().await.unwrap();
    ch.exec(true, "scp -f image.bin").await.unwrap();
    ch.data_bytes(vec![0]).await.unwrap();
    let mut out = Vec::new();
    let mut status = None;
    let mut acks = 0;
    while let Some(msg) = tokio::time::timeout(Duration::from_secs(10), ch.wait())
        .await
        .unwrap()
    {
        match msg {
            russh::ChannelMsg::Data { data } => {
                out.extend_from_slice(&data);
                let text = String::from_utf8_lossy(&out).to_string();
                if acks == 0 && text.contains('\n') {
                    acks = 1;
                    ch.data_bytes(vec![0]).await.unwrap();
                }
                if acks == 1 && out.ends_with(b"0123456789\0") {
                    acks = 2;
                    ch.data_bytes(vec![0]).await.unwrap();
                }
            }
            russh::ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
            russh::ChannelMsg::Close => break,
            _ => {}
        }
    }
    assert_eq!(status, Some(0));
    assert!(String::from_utf8_lossy(&out).ends_with(" 10 image.bin\n0123456789\0"));

    // Not scp: refused with exit status 1.
    let (_, status) = scp_exec(&h, "cat /etc/passwd", &[]).await;
    assert_eq!(status, Some(1));

    srv.stop.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), srv.task).await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn session_limit_refuses_extra_connections() {
    let root = temp_root("limit");
    let srv = start(&root, AccessMode::ReadOnly, 1);
    let _first = login(srv.addr).await;
    // The second connection is dropped before SSH starts.
    let cfg = Arc::new(client::Config::default());
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        client::connect(cfg, srv.addr, AnyKey),
    )
    .await
    .unwrap();
    assert!(second.is_err());
    assert!(
        srv.events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SftpdEvent::Refused { .. }))
    );
    srv.stop.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), srv.task).await;
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn settings_are_validated() {
    let root = temp_root("cfg");
    let base = || SftpdConfig {
        ports: "2222".into(),
        bind: String::new(),
        root: root.display().to_string(),
        mode: AccessMode::ReadWrite,
        user: "backup".into(),
        password: "pw".into(),
        max_file_mb: 100,
        idle_secs: 300,
        session_minutes: 60,
        max_sessions: 4,
    };
    assert!(settings_from(base()).is_ok());
    assert!(
        settings_from(SftpdConfig {
            ports: "".into(),
            ..base()
        })
        .is_err()
    );
    assert!(
        settings_from(SftpdConfig {
            user: " ".into(),
            ..base()
        })
        .is_err()
    );
    assert!(
        settings_from(SftpdConfig {
            password: "".into(),
            ..base()
        })
        .is_err()
    );
    assert!(
        settings_from(SftpdConfig {
            bind: "nope".into(),
            ..base()
        })
        .is_err()
    );
    assert!(
        settings_from(SftpdConfig {
            root: "".into(),
            ..base()
        })
        .is_err()
    );
    assert!(
        settings_from(SftpdConfig {
            max_sessions: 0,
            ..base()
        })
        .is_err()
    );
    assert!(
        settings_from(SftpdConfig {
            idle_secs: 1,
            ..base()
        })
        .is_err()
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn auth_failures_are_capped() {
    let root = temp_root("authcap");
    let srv = start(&root, AccessMode::ReadOnly, 4);
    let mut h = connect(srv.addr).await;
    for _ in 0..server::MAX_AUTH_FAILURES {
        let r = h.authenticate_password("backup", "wrong").await.unwrap();
        assert!(!r.success());
    }
    // The right password is refused once the cap is reached.
    let r = h.authenticate_password("backup", "s3cret-pass").await;
    assert!(r.map(|r| !r.success()).unwrap_or(true));
    drop(h);
    let mut seen = false;
    for _ in 0..100 {
        if srv
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SftpdEvent::Disconnected { .. }))
        {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(seen, "{:?}", srv.events.lock().unwrap());
    srv.stop.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(10), srv.task).await;
    let _ = std::fs::remove_dir_all(&root);
}
