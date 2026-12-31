use std::{
    collections::{BTreeMap, VecDeque},
    io,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::{FutureExt, future::FusedFuture};
use nix::{
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::Command,
    sync::Mutex,
    time::{Instant, timeout},
};

pub(crate) mod files;
mod settle;

pub(crate) const FRAME_CAP: usize = 1024 * 1024;
const EXEC_DEADLINE_MS: u32 = 1_200_000;
const OUTPUT_CAP: usize = 64 * 1024;
const LAST_OUTPUT: Duration = Duration::from_secs(1);
const LEAVE_GROUP: Duration = Duration::from_millis(250);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("frame exceeds 1 MiB")]
    FrameTooLarge,
    #[error("invalid request: {0}")]
    Json(#[from] serde_json::Error),
    #[error("guest I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("invalid exec arguments")]
    InvalidExec,
}

impl Error {
    fn reason(&self) -> &'static str {
        match self {
            Self::FrameTooLarge => "frame_too_large",
            Self::Json(_) => "invalid_request",
            Self::Io(_) => "io",
            Self::InvalidExec => "invalid_exec",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op")]
pub(crate) enum Request {
    #[serde(rename = "exec", rename_all = "camelCase")]
    Exec {
        argv: Vec<String>,
        stdin: Option<String>,
        deadline_ms: u32,
        env: Option<BTreeMap<String, String>>,
        cwd: Option<PathBuf>,
    },
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "settle")]
    Settle,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Incoming {
    Copy(files::Copy),
    Request(Request),
}

#[derive(Serialize)]
#[serde(untagged)]
enum Response {
    Exec(Executed),
    Refused {
        outcome: &'static str,
        reason: &'static str,
    },
    Pong {
        ok: bool,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Executed {
    outcome: &'static str,
    exit_code: i32,
    stdout: String,
    stderr: String,
    truncated: bool,
    duration_ms: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_peak_bytes: Option<u64>,
}

struct Guest {
    home: PathBuf,
    identity: Option<(u32, u32)>,
    exec: Mutex<Option<PathBuf>>,
    copies: files::Worker,
}

pub async fn serve(stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<(), Error> {
    static GUEST: OnceLock<Guest> = OnceLock::new();
    GUEST
        .get_or_init(|| Guest {
            home: "/home/jail".into(),
            identity: Some((1000, 1000)),
            exec: Mutex::new(std::env::var_os("VM_RUNNER_RESET").map(PathBuf::from)),
            copies: files::Worker {
                program: "/usr/local/bin/vm-guest-agent".into(),
                args: &[COPY],
            },
        })
        .serve(stream)
        .await
}

pub const COPY: &str = "copy";
pub fn copy() -> Result<(), Error> {
    files::work()
}

impl Guest {
    async fn serve(&self, mut stream: impl AsyncRead + AsyncWrite + Unpin) -> Result<(), Error> {
        let bytes = read_frame(&mut stream).await?;
        let result = match serde_json::from_slice(&bytes) {
            Ok(Incoming::Copy(copy)) => {
                return self
                    .copies
                    .copy(&copy, &self.home, self.identity, stream)
                    .await;
            }
            Ok(Incoming::Request(request)) => {
                self.dispatch(request, async {
                    let _closed = stream.read_u8().await;
                })
                .await
            }
            Err(error) => Err(error.into()),
        };
        let response = match result {
            Ok(Some(response)) => response,
            Ok(None) => return Ok(()),
            Err(error) => Response::Refused {
                outcome: "not_executed",
                reason: error.reason(),
            },
        };
        write_frame(&mut stream, &response).await?;
        stream.shutdown().await?;
        Ok(())
    }

    async fn dispatch(
        &self,
        request: Request,
        disconnected: impl Future<Output = ()>,
    ) -> Result<Option<Response>, Error> {
        match request {
            Request::Exec {
                argv,
                stdin,
                deadline_ms,
                env,
                cwd,
            } => {
                if argv.first().is_none_or(String::is_empty) || deadline_ms > EXEC_DEADLINE_MS {
                    return Err(Error::InvalidExec);
                }
                tokio::pin!(disconnected);
                let mut pending_reset = tokio::select! {
                    biased;
                    () = &mut disconnected => return Ok(None),
                    lock = self.exec.lock() => lock,
                };
                let mut command = Command::new(&argv[0]);
                command
                    .args(&argv[1..])
                    .env_clear()
                    .env("PATH", "/usr/local/bin:/usr/bin:/bin")
                    .envs(
                        std::env::var_os("NODE_EXTRA_CA_CERTS")
                            .map(|value| ("NODE_EXTRA_CA_CERTS", value)),
                    )
                    .envs(env.unwrap_or_default())
                    .env("HOME", &self.home)
                    .current_dir(cwd.as_deref().unwrap_or(&self.home))
                    .process_group(0)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                if let Some((uid, gid)) = self.identity {
                    command.uid(uid).gid(gid);
                }
                let Some(mut result) = execute(
                    command,
                    stdin,
                    deadline_ms,
                    Path::new("/sys/fs/cgroup"),
                    disconnected,
                )
                .await?
                else {
                    return Ok(None);
                };
                if let Some(marker) = pending_reset.take() {
                    const NOTICE: &str = "Guest image changed. Your files were kept. System changes, including installed packages, were removed.\n";
                    result.truncated |= keep_tail(&mut result.stderr, OUTPUT_CAP - NOTICE.len());
                    result.stderr.insert_str(0, NOTICE);
                    if let Err(error) = tokio::fs::remove_file(marker).await {
                        eprintln!("could not clear the guest image change notice: {error}");
                    }
                }
                Ok(Some(Response::Exec(result)))
            }
            Request::Settle => {
                let ended = match self.identity {
                    Some((uid, _)) => settle::programs(Path::new("/proc"), uid).await,
                    None => Ok(()),
                };
                tokio::task::spawn_blocking(rustix::fs::sync)
                    .await
                    .map_err(io::Error::other)?;
                ended?;
                Ok(Some(Response::Pong { ok: true }))
            }
            Request::Ping => Ok(Some(Response::Pong { ok: true })),
        }
    }
}

pub(crate) async fn read_frame(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Error> {
    let size = stream.read_u32().await? as usize;
    if size > FRAME_CAP {
        return Err(Error::FrameTooLarge);
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}
pub(crate) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
) -> Result<(), Error> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > FRAME_CAP {
        return Err(Error::FrameTooLarge);
    }
    stream.write_u32(bytes.len() as u32).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

struct ProcessGroup(Option<Pid>);
impl ProcessGroup {
    // `setsid -f` exits before the program it forked has left this group.
    async fn settle(&self) {
        let until = Instant::now() + LEAVE_GROUP;
        while self.0.is_some_and(|group| kill(group, None).is_ok()) && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    fn kill(&mut self) -> io::Result<()> {
        if let Some(pid) = self.0.take() {
            match kill(pid, Signal::SIGKILL) {
                Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
                Err(error) => return Err(io::Error::from_raw_os_error(error as i32)),
            }
        }
        Ok(())
    }
}
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if let Err(error) = self.kill() {
            tracing::error!(name: "vm_runner.exec.cleanup_failed", target: crate::config::Category::VmExec.target(), {
                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec), %error,
            }, "guest process-group cleanup failed");
        }
    }
}

fn keep_tail(text: &mut String, limit: usize) -> bool {
    if text.len() <= limit {
        return false;
    }
    text.drain(..text.ceil_char_boundary(text.len() - limit));
    true
}

enum Keep {
    Start,
    End,
}

struct Output {
    keep: Keep,
    bytes: VecDeque<u8>,
    truncated: bool,
}
impl Output {
    fn new(keep: Keep) -> Self {
        Self {
            keep,
            bytes: VecDeque::new(),
            truncated: false,
        }
    }

    async fn drain(&mut self, mut stream: impl AsyncRead + Unpin) -> io::Result<()> {
        let mut buffer = [0; 8192];
        loop {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                return Ok(());
            }
            let excess = (self.bytes.len() + n).saturating_sub(OUTPUT_CAP);
            self.truncated |= excess > 0;
            match self.keep {
                Keep::Start => self.bytes.extend(&buffer[..n - excess]),
                Keep::End => {
                    self.bytes.drain(..excess);
                    self.bytes.extend(&buffer[..n]);
                }
            }
        }
    }

    fn text(mut self) -> (String, bool) {
        let mut text = String::from_utf8_lossy(self.bytes.make_contiguous()).into_owned();
        match self.keep {
            Keep::Start => {
                self.truncated |= text.len() > OUTPUT_CAP;
                text.truncate(text.floor_char_boundary(OUTPUT_CAP));
            }
            Keep::End => self.truncated |= keep_tail(&mut text, OUTPUT_CAP),
        }
        (text, self.truncated)
    }
}

struct ExecCgroup(PathBuf);
impl ExecCgroup {
    fn create(root: &Path) -> Option<(Self, std::fs::File)> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!("exec-{id}"));
        std::fs::create_dir(&path).ok()?;
        let group = Self(path);
        let procs = std::fs::File::create(group.0.join("cgroup.procs")).ok()?;
        Some((group, procs))
    }

    fn measurements(&self) -> Option<(u64, u64)> {
        let stat = std::fs::read_to_string(self.0.join("cpu.stat")).ok()?;
        let cpu = stat
            .lines()
            .find_map(|line| line.strip_prefix("usage_usec "))?
            .parse()
            .ok()?;
        let peak = std::fs::read_to_string(self.0.join("memory.peak"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        Some((cpu, peak))
    }

    async fn finish(self) -> Option<(u64, u64)> {
        let values = self.measurements();
        let _ = self.release().await;
        values
    }

    // Detached daemons (browse's Chromium, agent-browser) outlive their exec by design, so
    // survivors move to the parent group instead of pinning this one.
    async fn release(&self) -> Option<()> {
        let parent = self.0.parent()?.join("cgroup.procs");
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let events = std::fs::read_to_string(self.0.join("cgroup.events")).ok()?;
            if events.lines().any(|line| line == "populated 0") {
                return std::fs::remove_dir(&self.0).ok();
            }
            if Instant::now() >= deadline {
                return None;
            }
            for pid in std::fs::read_to_string(self.0.join("cgroup.procs"))
                .ok()?
                .split_whitespace()
            {
                drop(std::fs::write(&parent, pid));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
impl Drop for ExecCgroup {
    fn drop(&mut self) {
        drop(std::fs::remove_dir(&self.0));
    }
}

async fn execute(
    mut command: Command,
    input: Option<String>,
    deadline_ms: u32,
    cgroup_root: &Path,
    disconnected: impl Future<Output = ()>,
) -> Result<Option<Executed>, Error> {
    let start = Instant::now();
    let cgroup = ExecCgroup::create(cgroup_root).map(|(group, procs)| {
        #[expect(unsafe_code, reason = "pre_exec joins the exec cgroup before execve; the closure only calls write(2) on an fd opened before fork")]
        // SAFETY: After fork the closure only calls async-signal-safe write(2) through the descriptor opened as root.
        unsafe {
            command.pre_exec(move || {
                rustix::io::write(&procs, b"0")
                    .map(drop)
                    .map_err(io::Error::from)
            });
        }
        group
    });
    let mut child = command.spawn()?;
    let pid = child
        .id()
        .ok_or_else(|| io::Error::other("child has no pid"))?;
    let mut group = ProcessGroup(Some(Pid::from_raw(-(pid as i32))));
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing stdin"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing stderr"))?;
    let mut out = Output::new(Keep::Start);
    let mut err = Output::new(Keep::End);
    let pipes = async {
        tokio::try_join!(out.drain(stdout), err.drain(stderr), async {
            if let Some(input) = input
                && let Err(error) = stdin.write_all(input.as_bytes()).await
                && error.kind() != io::ErrorKind::BrokenPipe
            {
                return Err(error);
            }
            drop(stdin);
            Ok(())
        })
        .map(drop)
    };
    let ended = {
        let pipes = pipes.fuse();
        tokio::pin!(pipes);
        let exit = async {
            loop {
                tokio::select! {
                    status = child.wait() => return status,
                    piped = &mut pipes, if !pipes.is_terminated() => piped?,
                }
            }
        };
        let result = tokio::select! {
            biased;
            () = disconnected => None,
            result = timeout(Duration::from_millis(u64::from(deadline_ms)), exit) => Some(result),
        };
        match result {
            Some(Ok(Ok(status))) => {
                use std::os::unix::process::ExitStatusExt;
                let last = async {
                    group.settle().await;
                    group.kill()?;
                    if pipes.is_terminated() {
                        return Ok(());
                    }
                    timeout(LAST_OUTPUT, pipes).await.unwrap_or(Ok(()))
                };
                last.await.map(|()| {
                    let code = status.code();
                    Some((code.unwrap_or_else(|| -status.signal().unwrap_or(1)), false))
                })
            }
            failure => {
                async {
                    group.kill()?;
                    child.kill().await?;
                    if let Some(Ok(Err(error))) = failure {
                        return Err(error);
                    }
                    Ok::<_, io::Error>(failure.map(|_| (-9, true)))
                }
                .await
            }
        }
    };
    let duration = start.elapsed();
    let killed = group.kill();
    let measurements = match cgroup {
        Some(cgroup) => cgroup.finish().await,
        None => None,
    };
    let ended = ended?;
    killed?;
    let Some((exit_code, timed_out)) = ended else {
        return Ok(None);
    };
    let (stdout, out_truncated) = out.text();
    let (stderr, err_truncated) = err.text();
    Ok(Some(Executed {
        outcome: "executed",
        exit_code,
        stdout,
        stderr,
        truncated: out_truncated || err_truncated,
        duration_ms: duration.as_millis().try_into().unwrap_or(u64::MAX),
        timed_out,
        cpu_us: measurements.map(|(cpu, _)| cpu),
        memory_peak_bytes: measurements.map(|(_, peak)| peak),
    }))
}

#[cfg(test)]
pub(crate) mod tests;
