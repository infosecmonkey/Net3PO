//! SFTP v3 file system backed by the served folder. Every path goes through
//! the confinement helpers in `core`; uploads land in a hidden temporary file
//! that is renamed into place on close, so a failed upload leaves the old
//! file intact and a link at the target name is replaced, not followed.

use std::collections::HashMap;
use std::fs;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use russh_sftp::server::StatusReply;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use super::core::{self, PathError};
use super::server::{SftpdEvent, Shared};

/// Most open handles per SFTP session.
const MAX_HANDLES: usize = 32;
/// Largest read answered at once.
const MAX_READ: u32 = 64 * 1024;
/// Most entries returned for one folder.
const MAX_DIR_ENTRIES: usize = 5000;
/// Entries per READDIR reply.
const DIR_CHUNK: usize = 100;
/// Progress events at most this often per transfer.
const PROGRESS_EVERY_MS: u128 = 300;

struct Transfer {
    id: u32,
    file: tokio::fs::File,
    upload: bool,
    bytes: u64,
    started: Instant,
    last_progress: Instant,
    /// Uploads written to a temp file: (temp, final target).
    temp: Option<(PathBuf, PathBuf)>,
    failed: Option<String>,
}

enum OpenHandle {
    File(Box<Transfer>),
    Dir { entries: Vec<File>, pos: usize },
}

/// One SFTP session on one channel.
pub struct SftpFs {
    shared: Arc<Shared>,
    session: u32,
    handles: HashMap<String, OpenHandle>,
    next: u32,
    inited: bool,
}

type R<T> = Result<T, StatusReply>;

fn deny(msg: &str) -> StatusReply {
    StatusCode::PermissionDenied.with_message(msg)
}

fn path_err(e: PathError) -> StatusReply {
    match e {
        PathError::NotFound => StatusCode::NoSuchFile.with_message(e.to_string()),
        _ => StatusCode::PermissionDenied.with_message(e.to_string()),
    }
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".into(),
        language_tag: "en-US".into(),
    }
}

fn failure(msg: impl Into<String>) -> StatusReply {
    StatusCode::Failure.with_message(msg)
}

impl SftpFs {
    pub fn new(shared: Arc<Shared>, session: u32) -> Self {
        Self {
            shared,
            session,
            handles: HashMap::new(),
            next: 0,
            inited: false,
        }
    }

    fn root(&self) -> &std::path::Path {
        &self.shared.settings.root
    }

    fn mode(&self) -> core::AccessMode {
        self.shared.settings.mode
    }

    fn action(&self, ok: bool, message: String) {
        (self.shared.emit)(SftpdEvent::Action {
            session: self.session,
            ok,
            message,
        });
    }

    /// Log a refused request and build the reply.
    fn refuse(&self, what: &str, path: &str, reply: StatusReply) -> StatusReply {
        let why = reply
            .error_message
            .clone()
            .unwrap_or_else(|| reply.status_code.to_string());
        self.action(
            false,
            format!("{what} {} refused: {why}", core::truncate(path, 200)),
        );
        reply
    }

    fn new_handle(&mut self, h: OpenHandle) -> R<String> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(failure("too many open handles"));
        }
        self.next = self.next.wrapping_add(1);
        let name = format!("h{}", self.next);
        self.handles.insert(name.clone(), h);
        Ok(name)
    }

    fn start_transfer(&self, id: u32, upload: bool, path: &str) {
        (self.shared.emit)(SftpdEvent::TransferStart {
            id,
            session: self.session,
            protocol: "sftp".into(),
            direction: if upload { "upload" } else { "download" }.into(),
            file: core::truncate(path, 300),
        });
    }

    async fn open_read(&mut self, path: &str) -> R<String> {
        if !self.mode().can_read() {
            return Err(deny("downloads are off (write-only)"));
        }
        let real = core::resolve_existing(self.root(), path).map_err(path_err)?;
        if !real.is_file() {
            return Err(failure("not a regular file"));
        }
        let file = tokio::fs::File::open(&real)
            .await
            .map_err(|e| failure(format!("cannot open: {}", e.kind())))?;
        let shown = core::to_virtual(self.root(), &real);
        let id = self.shared.transfer_id();
        self.start_transfer(id, false, &shown);
        self.new_handle(OpenHandle::File(Box::new(Transfer {
            id,
            file,
            upload: false,
            bytes: 0,
            started: Instant::now(),
            last_progress: Instant::now(),
            temp: None,
            failed: None,
        })))
    }

    async fn open_write(&mut self, path: &str, flags: OpenFlags) -> R<String> {
        if !self.mode().can_write() {
            return Err(deny("uploads are off (read-only)"));
        }
        let (parent, name) = core::resolve_entry(self.root(), path).map_err(path_err)?;
        let target = parent.join(&name);
        let existing = fs::symlink_metadata(&target).ok();
        if let Some(m) = &existing {
            if m.is_dir() {
                return Err(failure("is a folder"));
            }
            if flags.contains(OpenFlags::EXCLUDE) {
                return Err(failure("file exists"));
            }
        } else if !flags.contains(OpenFlags::CREATE) {
            return Err(StatusCode::NoSuchFile.into());
        }

        // Resume or append keeps the existing bytes; anything else is a
        // fresh upload into a temporary file.
        let in_place = existing.is_some() && !flags.contains(OpenFlags::TRUNCATE);
        let id = self.shared.transfer_id();
        let (file, temp, real) = if in_place {
            // Resume or append: write the existing file itself, after
            // confirming it (or its link target) is inside the root.
            let real = core::resolve_existing(self.root(), path).map_err(path_err)?;
            if !real.is_file() {
                return Err(failure("not a regular file"));
            }
            let f = tokio::fs::OpenOptions::new()
                .write(true)
                .append(flags.contains(OpenFlags::APPEND))
                .open(&real)
                .await
                .map_err(|e| failure(format!("cannot open: {}", e.kind())))?;
            (f, None, real)
        } else {
            let tmp = core::upload_temp_path(&target, id);
            let f = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .await
                .map_err(|e| failure(format!("cannot create: {}", e.kind())))?;
            (f, Some((tmp, target.clone())), target)
        };
        let shown = core::to_virtual(self.root(), &real);
        self.start_transfer(id, true, &shown);
        self.new_handle(OpenHandle::File(Box::new(Transfer {
            id,
            file,
            upload: true,
            bytes: 0,
            started: Instant::now(),
            last_progress: Instant::now(),
            temp,
            failed: None,
        })))
    }

    /// Finish a transfer: rename an upload into place (or discard it on
    /// failure) and report the result.
    async fn finish(&self, mut t: Transfer, closed: bool) -> Result<(), String> {
        let _ = t.file.flush().await;
        let sync = if t.upload {
            t.file.sync_all().await.map_err(|e| e.kind().to_string())
        } else {
            Ok(())
        };
        drop(t.file);
        let mut result = match (&t.failed, closed, sync) {
            (Some(why), _, _) => Err(why.clone()),
            (None, false, _) => Err("connection closed before the file was closed".into()),
            (None, true, Err(e)) => Err(format!("write failed: {e}")),
            (None, true, Ok(())) => Ok(()),
        };
        if let Some((tmp, target)) = &t.temp {
            if result.is_ok()
                && let Err(e) = tokio::fs::rename(tmp, target).await
            {
                result = Err(format!("could not save the file: {}", e.kind()));
            }
            if result.is_err() {
                let _ = tokio::fs::remove_file(tmp).await;
            }
        }
        (self.shared.emit)(SftpdEvent::TransferEnd {
            id: t.id,
            bytes: t.bytes,
            ok: result.is_ok(),
            millis: t.started.elapsed().as_millis() as u64,
            message: match &result {
                Ok(()) => if t.upload { "received" } else { "sent" }.into(),
                Err(e) => e.clone(),
            },
        });
        result
    }

    fn attrs_of(meta: &fs::Metadata) -> FileAttributes {
        let mut a = FileAttributes::from(meta);
        // Owner ids mean nothing to the client; keep the listing clean.
        a.uid = Some(0);
        a.gid = Some(0);
        if meta.file_type().is_symlink() {
            a.remove_type(russh_sftp::protocol::FileMode::REG);
            a.set_symlink(true);
        }
        a
    }

    fn stat_path(&self, path: &str) -> R<FileAttributes> {
        let real = core::resolve_existing(self.root(), path).map_err(path_err)?;
        let meta = fs::metadata(&real).map_err(|_| StatusReply::from(StatusCode::NoSuchFile))?;
        Ok(Self::attrs_of(&meta))
    }
}

impl Drop for SftpFs {
    fn drop(&mut self) {
        // The channel went away with files still open: discard partial
        // uploads and report the transfers as failed.
        for (_, h) in self.handles.drain() {
            if let OpenHandle::File(t) = h {
                if let Some((tmp, _)) = &t.temp {
                    let _ = fs::remove_file(tmp);
                }
                (self.shared.emit)(SftpdEvent::TransferEnd {
                    id: t.id,
                    bytes: t.bytes,
                    ok: false,
                    millis: t.started.elapsed().as_millis() as u64,
                    message: t
                        .failed
                        .clone()
                        .unwrap_or_else(|| "connection closed before the file was closed".into()),
                });
            }
        }
    }
}

impl russh_sftp::server::Handler for SftpFs {
    type Error = StatusReply;

    fn unimplemented(&self) -> StatusReply {
        StatusCode::OpUnsupported.into()
    }

    async fn init(&mut self, _version: u32, _ext: HashMap<String, String>) -> R<Version> {
        if self.inited {
            return Err(StatusCode::BadMessage.into());
        }
        self.inited = true;
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> R<Handle> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(failure("too many open handles"));
        }
        let write = pflags.intersects(
            OpenFlags::WRITE | OpenFlags::APPEND | OpenFlags::CREATE | OpenFlags::TRUNCATE,
        );
        let res = if write {
            self.open_write(&filename, pflags).await
        } else {
            self.open_read(&filename).await
        };
        match res {
            Ok(handle) => Ok(Handle { id, handle }),
            Err(e) => Err(self.refuse(if write { "upload" } else { "download" }, &filename, e)),
        }
    }

    async fn close(&mut self, id: u32, handle: String) -> R<Status> {
        match self.handles.remove(&handle) {
            Some(OpenHandle::File(t)) => match self.finish(*t, true).await {
                Ok(()) => Ok(ok(id)),
                Err(e) => Err(failure(e)),
            },
            Some(OpenHandle::Dir { .. }) => Ok(ok(id)),
            None => Err(failure("unknown handle")),
        }
    }

    async fn read(&mut self, id: u32, handle: String, offset: u64, len: u32) -> R<Data> {
        let Some(OpenHandle::File(t)) = self.handles.get_mut(&handle) else {
            return Err(failure("unknown handle"));
        };
        if t.upload {
            return Err(deny("handle is open for upload"));
        }
        let want = len.min(MAX_READ) as usize;
        let mut buf = vec![0u8; want];
        t.file
            .seek(SeekFrom::Start(offset))
            .await
            .map_err(|_| failure("seek failed"))?;
        let mut got = 0;
        while got < want {
            match t.file.read(&mut buf[got..]).await {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => return Err(failure("read failed")),
            }
        }
        if got == 0 {
            return Err(StatusCode::Eof.into());
        }
        buf.truncate(got);
        t.bytes = t.bytes.max(offset.saturating_add(got as u64));
        progress(&self.shared, t);
        Ok(Data { id, data: buf })
    }

    async fn write(&mut self, id: u32, handle: String, offset: u64, data: Vec<u8>) -> R<Status> {
        let max = self.shared.settings.max_file_size;
        let Some(OpenHandle::File(t)) = self.handles.get_mut(&handle) else {
            return Err(failure("unknown handle"));
        };
        if !t.upload {
            return Err(deny("handle is open for download"));
        }
        if t.failed.is_some() {
            return Err(failure("upload already failed"));
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > max {
            t.failed = Some(format!("file is larger than the {} limit", fmt_size(max)));
            return Err(failure("file size limit exceeded"));
        }
        let res = async {
            t.file.seek(SeekFrom::Start(offset)).await?;
            t.file.write_all(&data).await
        }
        .await;
        if let Err(e) = res {
            t.failed = Some(format!("write failed: {}", e.kind()));
            return Err(failure("write failed"));
        }
        t.bytes = t.bytes.max(end);
        progress(&self.shared, t);
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> R<Attrs> {
        if core::components(&path).map_err(path_err)?.is_empty() {
            return self.stat(id, path).await;
        }
        let (parent, name) = core::resolve_entry(self.root(), &path).map_err(path_err)?;
        let meta = fs::symlink_metadata(parent.join(name))
            .map_err(|_| StatusReply::from(StatusCode::NoSuchFile))?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_of(&meta),
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> R<Attrs> {
        Ok(Attrs {
            id,
            attrs: self.stat_path(&path)?,
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> R<Attrs> {
        let Some(OpenHandle::File(t)) = self.handles.get(&handle) else {
            return Err(failure("unknown handle"));
        };
        let meta = t
            .file
            .metadata()
            .await
            .map_err(|_| failure("stat failed"))?;
        Ok(Attrs {
            id,
            attrs: Self::attrs_of(&meta),
        })
    }

    async fn setstat(&mut self, id: u32, path: String, _attrs: FileAttributes) -> R<Status> {
        // Times and permissions are not applied; accept so clients that
        // set them after an upload do not report an error.
        if !self.mode().can_write() {
            return Err(deny("read-only"));
        }
        core::resolve_existing(self.root(), &path).map_err(path_err)?;
        Ok(ok(id))
    }

    async fn fsetstat(&mut self, id: u32, handle: String, _attrs: FileAttributes) -> R<Status> {
        if !self.handles.contains_key(&handle) {
            return Err(failure("unknown handle"));
        }
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> R<Handle> {
        if !self.mode().can_read() {
            return Err(self.refuse("list", &path, deny("listing is off (write-only)")));
        }
        let real = core::resolve_existing(self.root(), &path).map_err(path_err)?;
        let rd = fs::read_dir(&real).map_err(|_| failure("not a folder"))?;
        let mut entries = Vec::new();
        for e in rd.flatten().take(MAX_DIR_ENTRIES) {
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(meta) = e.path().symlink_metadata() else {
                continue;
            };
            entries.push(File::new(name, Self::attrs_of(&meta)));
        }
        entries.sort_by(|a, b| a.filename.cmp(&b.filename));
        let handle = self.new_handle(OpenHandle::Dir { entries, pos: 0 })?;
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> R<Name> {
        let Some(OpenHandle::Dir { entries, pos }) = self.handles.get_mut(&handle) else {
            return Err(failure("unknown handle"));
        };
        if *pos >= entries.len() {
            return Err(StatusCode::Eof.into());
        }
        let end = (*pos + DIR_CHUNK).min(entries.len());
        let files = entries[*pos..end].to_vec();
        *pos = end;
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: String) -> R<Status> {
        let res = (|| {
            if !self.mode().can_modify() {
                return Err(deny("delete is off"));
            }
            let (parent, name) = core::resolve_entry(self.root(), &filename).map_err(path_err)?;
            let p = parent.join(name);
            let meta =
                fs::symlink_metadata(&p).map_err(|_| StatusReply::from(StatusCode::NoSuchFile))?;
            if meta.is_dir() {
                return Err(failure("is a folder"));
            }
            fs::remove_file(&p).map_err(|e| failure(format!("delete failed: {}", e.kind())))
        })();
        match res {
            Ok(()) => {
                self.action(true, format!("deleted {}", core::truncate(&filename, 200)));
                Ok(ok(id))
            }
            Err(e) => Err(self.refuse("delete", &filename, e)),
        }
    }

    async fn mkdir(&mut self, id: u32, path: String, _attrs: FileAttributes) -> R<Status> {
        let res = (|| {
            if !self.mode().can_write() {
                return Err(deny("read-only"));
            }
            let (parent, name) = core::resolve_entry(self.root(), &path).map_err(path_err)?;
            fs::create_dir(parent.join(name))
                .map_err(|e| failure(format!("mkdir failed: {}", e.kind())))
        })();
        match res {
            Ok(()) => {
                self.action(
                    true,
                    format!("created folder {}", core::truncate(&path, 200)),
                );
                Ok(ok(id))
            }
            Err(e) => Err(self.refuse("mkdir", &path, e)),
        }
    }

    async fn rmdir(&mut self, id: u32, path: String) -> R<Status> {
        let res = (|| {
            if !self.mode().can_modify() {
                return Err(deny("delete is off"));
            }
            let (parent, name) = core::resolve_entry(self.root(), &path).map_err(path_err)?;
            let p = parent.join(name);
            let meta =
                fs::symlink_metadata(&p).map_err(|_| StatusReply::from(StatusCode::NoSuchFile))?;
            if !meta.is_dir() {
                return Err(failure("not a folder"));
            }
            fs::remove_dir(&p).map_err(|e| failure(format!("rmdir failed: {}", e.kind())))
        })();
        match res {
            Ok(()) => {
                self.action(
                    true,
                    format!("removed folder {}", core::truncate(&path, 200)),
                );
                Ok(ok(id))
            }
            Err(e) => Err(self.refuse("rmdir", &path, e)),
        }
    }

    async fn realpath(&mut self, id: u32, path: String) -> R<Name> {
        let p = core::normalize(&path).map_err(path_err)?;
        Ok(Name {
            id,
            files: vec![File::dummy(p)],
        })
    }

    async fn rename(&mut self, id: u32, oldpath: String, newpath: String) -> R<Status> {
        let res = (|| {
            if !self.mode().can_write() {
                return Err(deny("read-only"));
            }
            let (op, on) = core::resolve_entry(self.root(), &oldpath).map_err(path_err)?;
            let (np, nn) = core::resolve_entry(self.root(), &newpath).map_err(path_err)?;
            let from = op.join(on);
            let to = np.join(nn);
            fs::symlink_metadata(&from).map_err(|_| StatusReply::from(StatusCode::NoSuchFile))?;
            // SFTP v3 rename never replaces an existing name.
            if fs::symlink_metadata(&to).is_ok() {
                return Err(failure("target exists"));
            }
            fs::rename(&from, &to).map_err(|e| failure(format!("rename failed: {}", e.kind())))
        })();
        match res {
            Ok(()) => {
                self.action(
                    true,
                    format!(
                        "renamed {} to {}",
                        core::truncate(&oldpath, 200),
                        core::truncate(&newpath, 200)
                    ),
                );
                Ok(ok(id))
            }
            Err(e) => Err(self.refuse("rename", &oldpath, e)),
        }
    }
}

/// Report progress, at most every `PROGRESS_EVERY_MS` per transfer.
fn progress(shared: &Shared, t: &mut Transfer) {
    if t.last_progress.elapsed().as_millis() >= PROGRESS_EVERY_MS {
        t.last_progress = Instant::now();
        (shared.emit)(SftpdEvent::TransferProgress {
            id: t.id,
            bytes: t.bytes,
        });
    }
}

/// Human size for messages.
pub fn fmt_size(n: u64) -> String {
    const MB: u64 = 1024 * 1024;
    if n >= 1024 * MB && n.is_multiple_of(1024 * MB) {
        format!("{} GB", n / (1024 * MB))
    } else if n >= MB {
        format!("{} MB", n / MB)
    } else {
        format!("{n} bytes")
    }
}
