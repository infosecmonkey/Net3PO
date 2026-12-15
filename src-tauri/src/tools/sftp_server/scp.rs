//! Legacy SCP (the `scp -t` / `scp -f` exec protocol) used by most network
//! devices. Single files only, no recursion. Control lines are parsed
//! strictly and capped in length, upload sizes are checked against the limit
//! before any data is read, and every read has a timeout. Generic over the
//! byte streams so it can be tested without SSH.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::core::{self, PathError, ScpDirection, ScpMsg, ScpRequest};
use super::server::{SftpdEvent, Shared};
use super::sftp::fmt_size;

/// Longest control line accepted.
const MAX_LINE: usize = 1024;
/// Copy buffer.
const CHUNK: usize = 32 * 1024;
/// Most files in one `scp -t` run.
const MAX_FILES: usize = 1000;

/// Run one SCP exec request over the given streams. Returns the exit status
/// for the channel (0 on success).
pub async fn run<Rd, Wr>(
    req: &ScpRequest,
    rd: &mut Rd,
    wr: &mut Wr,
    shared: &Arc<Shared>,
    session: u32,
) -> u32
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    let mut io = Io {
        rd,
        wr,
        timeout: shared.settings.idle_timeout,
    };
    let ctx = Ctx { shared, session };
    let res = match req.direction {
        ScpDirection::Sink => sink(req, &mut io, &ctx).await,
        ScpDirection::Source => source(req, &mut io, &ctx).await,
    };
    let _ = io.wr.flush().await;
    match res {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

struct Ctx<'a> {
    shared: &'a Arc<Shared>,
    session: u32,
}

impl Ctx<'_> {
    fn root(&self) -> &Path {
        &self.shared.settings.root
    }
    fn emit(&self, ev: SftpdEvent) {
        (self.shared.emit)(ev);
    }
    fn refused(&self, what: &str, path: &str, why: &str) {
        self.emit(SftpdEvent::Action {
            session: self.session,
            ok: false,
            message: format!("scp {what} {} refused: {why}", core::truncate(path, 200)),
        });
    }
}

struct Io<'a, Rd, Wr> {
    rd: &'a mut Rd,
    wr: &'a mut Wr,
    timeout: Duration,
}

impl<Rd: AsyncRead + Unpin, Wr: AsyncWrite + Unpin> Io<'_, Rd, Wr> {
    async fn read_some(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        match tokio::time::timeout(self.timeout, self.rd.read(buf)).await {
            Ok(Ok(n)) => Ok(n),
            Ok(Err(e)) => Err(format!("read failed: {}", e.kind())),
            Err(_) => Err("timed out waiting for the client".into()),
        }
    }

    async fn read_byte(&mut self) -> Result<Option<u8>, String> {
        let mut b = [0u8; 1];
        Ok(match self.read_some(&mut b).await? {
            0 => None,
            _ => Some(b[0]),
        })
    }

    /// Read a control line without its newline. `None` on a clean EOF
    /// before the first byte.
    async fn read_line(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut line = Vec::new();
        loop {
            match self.read_byte().await? {
                None if line.is_empty() => return Ok(None),
                None => return Err("connection closed mid-line".into()),
                Some(b'\n') => return Ok(Some(line)),
                Some(b) => {
                    if line.len() >= MAX_LINE {
                        return Err("control line too long".into());
                    }
                    line.push(b);
                }
            }
        }
    }

    /// Wait for the peer's `\0`; a `\x01`/`\x02` reply carries its message.
    async fn read_ack(&mut self) -> Result<(), String> {
        match self.read_byte().await? {
            Some(0) => Ok(()),
            Some(1 | 2) => {
                let msg = self.read_line().await?.unwrap_or_default();
                Err(format!(
                    "client: {}",
                    core::truncate(&String::from_utf8_lossy(&msg), 200)
                ))
            }
            Some(_) => Err("unexpected reply from the client".into()),
            None => Err("connection closed".into()),
        }
    }

    async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.wr
            .write_all(data)
            .await
            .map_err(|e| format!("write failed: {}", e.kind()))
    }

    async fn ack(&mut self) -> Result<(), String> {
        self.send(&[0]).await?;
        self.wr
            .flush()
            .await
            .map_err(|e| format!("write failed: {}", e.kind()))
    }

    /// Send an SCP error to the client (fatal ends its run).
    async fn send_error(&mut self, fatal: bool, msg: &str) {
        let mut out = vec![if fatal { 2 } else { 1 }];
        out.extend_from_slice(format!("scp: {}\n", msg.replace('\n', " ")).as_bytes());
        let _ = self.wr.write_all(&out).await;
        let _ = self.wr.flush().await;
    }
}

/// Fail with a message to the client and the log.
async fn refuse<Rd, Wr>(
    io: &mut Io<'_, Rd, Wr>,
    ctx: &Ctx<'_>,
    what: &str,
    path: &str,
    why: &str,
) -> Result<(), String>
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    ctx.refused(what, path, why);
    io.send_error(true, why).await;
    Err(why.to_string())
}

fn path_msg(e: &PathError) -> String {
    e.to_string()
}

/// `scp -t`: receive files from the client.
async fn sink<Rd, Wr>(
    req: &ScpRequest,
    io: &mut Io<'_, Rd, Wr>,
    ctx: &Ctx<'_>,
) -> Result<(), String>
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    let settings = &ctx.shared.settings;
    if !settings.mode.can_write() {
        return refuse(io, ctx, "upload", &req.path, "uploads are off (read-only)").await;
    }
    // A target that is an existing folder receives files by their own
    // names; otherwise the target names the one file to write.
    let target_dir = match core::resolve_existing(ctx.root(), &req.path) {
        Ok(p) if p.is_dir() => Some(p),
        Ok(_) | Err(PathError::NotFound) => None,
        Err(e) => return refuse(io, ctx, "upload", &req.path, &path_msg(&e)).await,
    };
    if req.target_is_dir && target_dir.is_none() {
        return refuse(io, ctx, "upload", &req.path, "target is not a folder").await;
    }
    io.ack().await?;

    let mut files = 0usize;
    loop {
        let Some(line) = io.read_line().await? else {
            return Ok(());
        };
        match core::parse_scp_line(&line) {
            Err(why) => return refuse(io, ctx, "upload", &req.path, why).await,
            Ok(ScpMsg::Time { .. }) | Ok(ScpMsg::EndDir) => io.ack().await?,
            Ok(ScpMsg::Dir { name }) => {
                return refuse(
                    io,
                    ctx,
                    "upload",
                    &name,
                    "folders are not supported (no -r)",
                )
                .await;
            }
            Ok(ScpMsg::PeerError { message, .. }) => {
                ctx.refused("upload", &req.path, &format!("client: {message}"));
                return Err(message);
            }
            Ok(ScpMsg::File { size, name, .. }) => {
                files += 1;
                if files > MAX_FILES {
                    return refuse(io, ctx, "upload", &name, "too many files in one copy").await;
                }
                let target = match &target_dir {
                    Some(dir) => dir.join(&name),
                    None if files > 1 => {
                        return refuse(
                            io,
                            ctx,
                            "upload",
                            &name,
                            "several files need a folder target",
                        )
                        .await;
                    }
                    None => match core::resolve_entry(ctx.root(), &req.path) {
                        Ok((parent, n)) => parent.join(n),
                        Err(e) => return refuse(io, ctx, "upload", &req.path, &path_msg(&e)).await,
                    },
                };
                let shown = core::to_virtual(ctx.root(), &target);
                if target.is_dir() {
                    return refuse(io, ctx, "upload", &shown, "is a folder").await;
                }
                if size > settings.max_file_size {
                    let why = format!(
                        "file is larger than the {} limit",
                        fmt_size(settings.max_file_size)
                    );
                    return refuse(io, ctx, "upload", &shown, &why).await;
                }
                receive_file(io, ctx, &target, &shown, size).await?;
            }
        }
    }
}

/// Receive one file's bytes into a temp file and rename it into place.
async fn receive_file<Rd, Wr>(
    io: &mut Io<'_, Rd, Wr>,
    ctx: &Ctx<'_>,
    target: &Path,
    shown: &str,
    size: u64,
) -> Result<(), String>
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    let id = ctx.shared.transfer_id();
    let tmp = core::upload_temp_path(target, id);
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .await
    {
        Ok(f) => f,
        Err(e) => {
            let why = format!("cannot create: {}", e.kind());
            return refuse(io, ctx, "upload", shown, &why).await;
        }
    };
    ctx.emit(SftpdEvent::TransferStart {
        id,
        session: ctx.session,
        protocol: "scp".into(),
        direction: "upload".into(),
        file: core::truncate(shown, 300),
    });
    let started = Instant::now();
    let mut done = 0u64;
    let res: Result<(), String> = async {
        io.ack().await?;
        let mut buf = vec![0u8; CHUNK];
        let mut last = Instant::now();
        while done < size {
            let want = (size - done).min(CHUNK as u64) as usize;
            let n = io.read_some(&mut buf[..want]).await?;
            if n == 0 {
                return Err("connection closed mid-file".into());
            }
            file.write_all(&buf[..n])
                .await
                .map_err(|e| format!("write failed: {}", e.kind()))?;
            done += n as u64;
            if last.elapsed() >= Duration::from_millis(300) {
                last = Instant::now();
                ctx.emit(SftpdEvent::TransferProgress { id, bytes: done });
            }
        }
        io.read_ack().await?;
        file.flush()
            .await
            .map_err(|e| format!("write failed: {}", e.kind()))?;
        file.sync_all()
            .await
            .map_err(|e| format!("write failed: {}", e.kind()))?;
        Ok(())
    }
    .await;
    drop(file);
    let res = match res {
        Ok(()) => tokio::fs::rename(&tmp, target)
            .await
            .map_err(|e| format!("could not save the file: {}", e.kind())),
        Err(e) => Err(e),
    };
    if res.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    ctx.emit(SftpdEvent::TransferEnd {
        id,
        bytes: done,
        ok: res.is_ok(),
        millis: started.elapsed().as_millis() as u64,
        message: match &res {
            Ok(()) => "received".into(),
            Err(e) => e.clone(),
        },
    });
    match res {
        Ok(()) => io.ack().await,
        Err(e) => {
            io.send_error(true, &e).await;
            Err(e)
        }
    }
}

/// `scp -f`: send one file to the client.
async fn source<Rd, Wr>(
    req: &ScpRequest,
    io: &mut Io<'_, Rd, Wr>,
    ctx: &Ctx<'_>,
) -> Result<(), String>
where
    Rd: AsyncRead + Unpin,
    Wr: AsyncWrite + Unpin,
{
    io.read_ack().await?;
    if !ctx.shared.settings.mode.can_read() {
        return refuse(
            io,
            ctx,
            "download",
            &req.path,
            "downloads are off (write-only)",
        )
        .await;
    }
    let real: PathBuf = match core::resolve_existing(ctx.root(), &req.path) {
        Ok(p) => p,
        Err(e) => return refuse(io, ctx, "download", &req.path, &path_msg(&e)).await,
    };
    let shown = core::to_virtual(ctx.root(), &real);
    if !real.is_file() {
        return refuse(io, ctx, "download", &shown, "not a regular file").await;
    }
    let name = real
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !core::is_plain_name(&name) {
        return refuse(
            io,
            ctx,
            "download",
            &shown,
            "file name cannot be sent over scp",
        )
        .await;
    }
    let mut file = match tokio::fs::File::open(&real).await {
        Ok(f) => f,
        Err(e) => {
            let why = format!("cannot open: {}", e.kind());
            return refuse(io, ctx, "download", &shown, &why).await;
        }
    };
    let meta = file
        .metadata()
        .await
        .map_err(|e| format!("stat failed: {}", e.kind()))?;
    let size = meta.len();
    if req.preserve {
        let secs = |t: std::io::Result<std::time::SystemTime>| {
            t.ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0)
        };
        let line = format!("T{} 0 {} 0\n", secs(meta.modified()), secs(meta.accessed()));
        io.send(line.as_bytes()).await?;
        io.read_ack().await?;
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    };
    #[cfg(not(unix))]
    let mode = 0o644;
    io.send(core::scp_file_line(mode, size, &name).as_bytes())
        .await?;
    io.read_ack().await?;

    let id = ctx.shared.transfer_id();
    ctx.emit(SftpdEvent::TransferStart {
        id,
        session: ctx.session,
        protocol: "scp".into(),
        direction: "download".into(),
        file: core::truncate(&shown, 300),
    });
    let started = Instant::now();
    let mut sent = 0u64;
    let res: Result<(), String> = async {
        let mut buf = vec![0u8; CHUNK];
        let mut last = Instant::now();
        // Send exactly the size announced, even if the file changes.
        while sent < size {
            let want = (size - sent).min(CHUNK as u64) as usize;
            let n = file
                .read(&mut buf[..want])
                .await
                .map_err(|e| format!("read failed: {}", e.kind()))?;
            if n == 0 {
                return Err("file shrank while sending".into());
            }
            io.send(&buf[..n]).await?;
            sent += n as u64;
            if last.elapsed() >= Duration::from_millis(300) {
                last = Instant::now();
                ctx.emit(SftpdEvent::TransferProgress { id, bytes: sent });
            }
        }
        io.ack().await?;
        io.read_ack().await
    }
    .await;
    ctx.emit(SftpdEvent::TransferEnd {
        id,
        bytes: sent,
        ok: res.is_ok(),
        millis: started.elapsed().as_millis() as u64,
        message: match &res {
            Ok(()) => "sent".into(),
            Err(e) => e.clone(),
        },
    });
    if let Err(e) = &res {
        io.send_error(true, e).await;
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::sftp_server::core::{AccessMode, parse_scp_command};
    use crate::tools::sftp_server::server::{Settings, Shared};
    use std::sync::Mutex;
    use tokio::io::duplex;

    fn temp_root(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("omnipacket_sftpd_scp_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::canonicalize(&d).unwrap()
    }

    fn shared(
        root: &Path,
        mode: AccessMode,
        max: u64,
    ) -> (Arc<Shared>, Arc<Mutex<Vec<SftpdEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let ev = events.clone();
        let s = Shared::new(
            Settings {
                root: root.to_path_buf(),
                mode,
                max_file_size: max,
                user: "u".into(),
                password: zeroize::Zeroizing::new("p".into()),
                idle_timeout: Duration::from_secs(5),
                session_limit: None,
                max_sessions: 4,
            },
            Arc::new(move |e| ev.lock().unwrap().push(e)),
        );
        (Arc::new(s), events)
    }

    /// Run the server side against a scripted client. Returns (exit code,
    /// bytes the server wrote).
    async fn script(cmd: &str, shared: &Arc<Shared>, client_bytes: Vec<u8>) -> (u32, Vec<u8>) {
        let req = parse_scp_command(cmd).unwrap();
        let (mut client_w, mut server_r) = duplex(1 << 20);
        let (mut server_w, mut client_r) = duplex(1 << 20);
        client_w.write_all(&client_bytes).await.unwrap();
        drop(client_w);
        let code = run(&req, &mut server_r, &mut server_w, shared, 1).await;
        drop(server_w);
        let mut out = Vec::new();
        client_r.read_to_end(&mut out).await.unwrap();
        (code, out)
    }

    #[tokio::test]
    async fn sink_receives_into_folder() {
        let root = temp_root("sink");
        let (sh, events) = shared(&root, AccessMode::ReadWrite, 1 << 20);
        let mut c = b"T1700000000 0 1700000000 0\nC0644 5 a.cfg\nhello\0".to_vec();
        c.extend_from_slice(b"C0644 3 b.cfg\nabc\0");
        let (code, out) = script("scp -p -t /", &sh, c).await;
        assert_eq!(code, 0, "{:?}", String::from_utf8_lossy(&out));
        // ready, T ack, C ack, data ack, C ack, data ack
        assert_eq!(out, vec![0; 6]);
        assert_eq!(std::fs::read(root.join("a.cfg")).unwrap(), b"hello");
        assert_eq!(std::fs::read(root.join("b.cfg")).unwrap(), b"abc");
        let ends = events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| matches!(e, SftpdEvent::TransferEnd { ok: true, .. }))
            .count();
        assert_eq!(ends, 2);
        assert_eq!(
            std::fs::read_dir(&root).unwrap().count(),
            2,
            "temp left behind"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn sink_to_named_file() {
        let root = temp_root("named");
        let (sh, _) = shared(&root, AccessMode::WriteOnly, 1 << 20);
        let (code, _) = script(
            "scp -t /backup.conf",
            &sh,
            b"C0600 2 whatever\nok\0".to_vec(),
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(std::fs::read(root.join("backup.conf")).unwrap(), b"ok");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn sink_refusals() {
        let root = temp_root("refuse");
        let (ro, _) = shared(&root, AccessMode::ReadOnly, 1 << 20);
        let (code, out) = script("scp -t /", &ro, b"C0644 1 a\nx\0".to_vec()).await;
        assert_eq!(code, 1);
        assert_eq!(out[0], 2);
        assert!(String::from_utf8_lossy(&out).contains("read-only"));

        let (small, _) = shared(&root, AccessMode::ReadWrite, 4);
        let (code, out) = script("scp -t /", &small, b"C0644 5 a\nhello\0".to_vec()).await;
        assert_eq!(code, 1);
        assert_eq!(&out[..2], &[0, 2]);
        assert!(String::from_utf8_lossy(&out).contains("limit"));

        let (rw, _) = shared(&root, AccessMode::ReadWrite, 1 << 20);
        let (code, _) = script("scp -t /", &rw, b"C0644 1 ../evil\nx\0".to_vec()).await;
        assert_eq!(code, 1);
        let (code, _) = script("scp -t /", &rw, b"D0755 0 dir\n".to_vec()).await;
        assert_eq!(code, 1);
        let (code, _) = script("scp -t /../x", &rw, Vec::new()).await;
        assert_eq!(code, 1);
        // Truncated data: the temp file is removed.
        let (code, _) = script("scp -t /", &rw, b"C0644 10 short\nabc".to_vec()).await;
        assert_eq!(code, 1);
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        // An over-long control line.
        let mut long = b"C0644 1 ".to_vec();
        long.extend(std::iter::repeat_n(b'a', 2000));
        let (code, _) = script("scp -t /", &rw, long).await;
        assert_eq!(code, 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn source_sends_file() {
        let root = temp_root("source");
        std::fs::write(root.join("fw.bin"), b"firmware").unwrap();
        let (sh, _) = shared(&root, AccessMode::ReadOnly, 1);
        // Client: start, ack C line, ack data.
        let (code, out) = script("scp -f /fw.bin", &sh, vec![0, 0, 0]).await;
        assert_eq!(code, 0);
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("C0"), "{text}");
        assert!(text.contains(" 8 fw.bin\nfirmware\0"), "{text}");

        let (wo, _) = shared(&root, AccessMode::WriteOnly, 1);
        let (code, out) = script("scp -f fw.bin", &wo, vec![0]).await;
        assert_eq!(code, 1);
        assert_eq!(out[0], 2);
        let (code, _) = script("scp -f /missing", &sh, vec![0]).await;
        assert_eq!(code, 1);
        let _ = std::fs::remove_dir_all(&root);
    }
}
