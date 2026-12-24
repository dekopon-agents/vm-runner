use nix::{
    errno::Errno,
    sys::signal::{Signal, kill},
    unistd::Pid,
};
use std::{collections::HashMap, io, path::Path, time::Duration};
use tokio::time::Instant;

const TOP: Duration = Duration::from_secs(4);
const REST: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(50);

// The user's live programs, each with its parent's process ID.
fn running(proc: &Path, uid: u32) -> io::Result<HashMap<i32, i32>> {
    let mut programs = HashMap::new();
    for entry in std::fs::read_dir(proc)? {
        let entry = entry?;
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        // One that ended since the listing has no status.
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let field = |name| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name)?.split_whitespace().next())
        };
        if field("Uid:") == Some(uid.to_string().as_str())
            && field("State:") != Some("Z")
            && let Some(parent) = field("PPid:").and_then(|parent| parent.parse().ok())
        {
            programs.insert(pid, parent);
        }
    }
    Ok(programs)
}
fn end(pids: impl Iterator<Item = i32>) -> io::Result<()> {
    for pid in pids {
        match kill(Pid::from_raw(pid), Signal::SIGTERM) {
            Ok(()) | Err(Errno::ESRCH) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
async fn ended_within(limit: Duration, proc: &Path, uid: u32) -> io::Result<bool> {
    let until = Instant::now() + limit;
    while !running(proc, uid)?.is_empty() {
        if Instant::now() >= until {
            return Ok(false);
        }
        tokio::time::sleep(POLL).await;
    }
    Ok(true)
}
// A browser saves its cookies when it is asked to end, through child processes that must still be
// there. So the programs at the top are asked first, and what is left after that a moment later.
pub(super) async fn programs(proc: &Path, uid: u32) -> io::Result<()> {
    let all = running(proc, uid)?;
    end(all
        .iter()
        .filter(|(_, parent)| !all.contains_key(parent))
        .map(|(pid, _)| *pid))?;
    if !ended_within(TOP, proc, uid).await? {
        end(running(proc, uid)?.into_keys())?;
        ended_within(REST, proc, uid).await?;
    }
    Ok(())
}
#[cfg(test)]
mod tests;
