use super::{Error, FRAME_CAP, read_frame, write_frame};
use crate::files::{Directory, Entry, Kind, Refused};
use aws_lc_rs::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Permissions},
    io::{self, Read, Seek},
    os::{
        fd::{AsFd, OwnedFd},
        unix::fs::{OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::UnixStream,
    process::Command,
};

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all_fields = "camelCase")]
pub(crate) enum Copy {
    #[serde(rename = "files.read")]
    Out { path: PathBuf, max_bytes: u64 },
    #[serde(rename = "files.write")]
    In { path: PathBuf, bytes: u64 },
}
// After `File` come its bytes. After `Ready` the other side sends its own, and `Written` ends that.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub(crate) enum CopyReply {
    File { bytes: u64, sha256: String },
    Directory(Directory),
    Ready,
    Written,
    NotExecuted(Refused),
}

// The agent is root, so a copy is the work of a child with the guest user's identity: what that user
// may not open, the kernel refuses. The child speaks the frame protocol on the socket that is its stdin.
pub(super) struct Worker {
    pub(super) program: PathBuf,
    pub(super) args: &'static [&'static str],
}
impl Worker {
    fn spawn(
        &self,
        home: &Path,
        identity: Option<(u32, u32)>,
    ) -> io::Result<(tokio::process::Child, UnixStream)> {
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        ours.set_nonblocking(true)?;
        let mut command = Command::new(&self.program);
        command
            .args(self.args)
            .env_clear()
            .current_dir(home)
            .stdin(Stdio::from(OwnedFd::from(theirs)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        if let Some((uid, gid)) = identity {
            command.uid(uid).gid(gid);
        }
        Ok((command.spawn()?, UnixStream::from_std(ours)?))
    }

    pub(super) async fn copy(
        &self,
        copy: &Copy,
        home: &Path,
        identity: Option<(u32, u32)>,
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
    ) -> Result<(), Error> {
        let (mut child, mut worker) = match self.spawn(home, identity) {
            Ok(spawned) => spawned,
            Err(error) => {
                let failed = Refused::CopyFailed {
                    error: error.to_string(),
                };
                write_frame(&mut stream, &CopyReply::NotExecuted(failed)).await?;
                return Ok(stream.shutdown().await?);
            }
        };
        write_frame(&mut worker, copy).await?;
        let (mut from_worker, mut to_worker) = worker.split();
        let (mut from_peer, mut to_peer) = tokio::io::split(&mut stream);
        let feed = async {
            // A broken peer reads as an end here too, and the worker then drops an unfinished file.
            let _fed = tokio::io::copy(&mut from_peer, &mut to_worker).await;
            let _ended = to_worker.shutdown().await;
            std::future::pending::<()>().await;
        };
        tokio::select! {
            result = tokio::io::copy(&mut from_worker, &mut to_peer) => { result?; }
            () = feed => {}
        }
        to_peer.shutdown().await?;
        child.wait().await?;
        Ok(())
    }
}

pub(super) fn work() -> Result<(), Error> {
    let socket = std::os::unix::net::UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    socket.set_nonblocking(true)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()?
        .block_on(async {
            let mut socket = UnixStream::from_std(socket)?;
            let copied = match serde_json::from_slice(&read_frame(&mut socket).await?)? {
                Copy::Out { path, max_bytes } => match open(&path, max_bytes) {
                    Ok(Opened::File(file, bytes, sha256)) => {
                        write_frame(&mut socket, &CopyReply::File { bytes, sha256 }).await?;
                        tokio::io::copy(
                            &mut tokio::fs::File::from_std(file).take(bytes),
                            &mut socket,
                        )
                        .await?;
                        return Ok(());
                    }
                    Ok(Opened::Directory(entries)) => Ok(CopyReply::Directory(entries)),
                    Err(refused) => Err(refused),
                },
                Copy::In { path, bytes } => receive(&path, bytes, &mut socket)
                    .await
                    .map(|()| CopyReply::Written),
            };
            write_frame(&mut socket, &copied.unwrap_or_else(CopyReply::NotExecuted)).await
        })
}

enum Opened {
    File(File, u64, String),
    Directory(Directory),
}
fn open(path: &Path, max_bytes: u64) -> Result<Opened, Refused> {
    let mut file = File::options()
        .read(true)
        // Opening a pipe nobody writes to must not wait.
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)?;
    let meta = file.metadata()?;
    if meta.is_dir() {
        return list(path).map(Opened::Directory);
    }
    if !meta.is_file() {
        return Err(Refused::NotAFile);
    }
    let bytes = meta.len();
    if bytes > max_bytes {
        return Err(Refused::FileTooLarge { bytes, max_bytes });
    }
    let sha256 = sha256(&mut file, bytes)?;
    file.rewind()?;
    Ok(Opened::File(file, bytes, sha256))
}
fn sha256(file: &mut File, bytes: u64) -> io::Result<String> {
    let mut hash = Context::new(&SHA256);
    let mut left = file.take(bytes);
    let mut buffer = [0; 64 * 1024];
    loop {
        match left.read(&mut buffer)? {
            0 => break,
            read => hash.update(&buffer[..read]),
        }
    }
    let digest = hash.finish();
    Ok(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}
fn list(path: &Path) -> Result<Directory, Refused> {
    let mut entries = Vec::new();
    // Room for the frame around the entries.
    let mut encoded = 64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let meta = match entry.metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            meta => meta?,
        };
        let kind = match meta.file_type() {
            kind if kind.is_file() => Kind::File,
            kind if kind.is_dir() => Kind::Directory,
            kind if kind.is_symlink() => Kind::Link,
            _ => Kind::Other,
        };
        let entry = Entry {
            name: entry.file_name().to_string_lossy().into_owned(),
            kind,
            bytes: meta.len(),
        };
        encoded += serde_json::to_vec(&entry).map_err(io::Error::from)?.len() + 1;
        if encoded > FRAME_CAP {
            return Err(Refused::DirectoryTooLarge);
        }
        entries.push(entry);
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Directory { entries })
}

// Links are followed first, so the file they lead to is the one replaced, by its own directory's rules.
fn target(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Err(error)
            if error.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(path).is_err() =>
        {
            let name = path.file_name().ok_or(error)?;
            let parent = path.parent().filter(|parent| *parent != Path::new(""));
            Ok(fs::canonicalize(parent.unwrap_or(Path::new(".")))?.join(name))
        }
        resolved => resolved,
    }
}
async fn receive(path: &Path, bytes: u64, socket: &mut UnixStream) -> Result<(), Refused> {
    let target = target(path)?;
    let replaced = match fs::metadata(&target) {
        Ok(meta) if !meta.is_file() => return Err(Refused::NotAFile),
        Ok(meta) => Some(meta.permissions()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    // Unlinked on every way out but the rename.
    let beside = tempfile::Builder::new()
        .prefix(".copy-")
        .permissions(Permissions::from_mode(0o666))
        .tempfile_in(target.parent().ok_or(Refused::NotAFile)?)?;
    write_frame(socket, &CopyReply::Ready)
        .await
        .map_err(io::Error::other)?;
    let mut body = socket.take(bytes);
    let mut file = tokio::fs::File::from_std(beside.as_file().try_clone()?);
    let written = async {
        let written = tokio::io::copy(&mut body, &mut file).await?;
        file.flush().await?;
        Ok::<_, io::Error>(written)
    };
    match written.await {
        Ok(written) if written == bytes => {}
        Ok(_) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
        Err(error) => {
            // The refusal is read only after the bytes sent ahead of it.
            tokio::io::copy(&mut body, &mut tokio::io::sink()).await?;
            return Err(error.into());
        }
    }
    if let Some(permissions) = replaced {
        beside.as_file().set_permissions(permissions)?;
    }
    beside.persist(target).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
