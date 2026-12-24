use super::{Error, Result, shared_file};
use crate::drive::{FILE, Fault};
use std::{
    fs::{File, TryLockError},
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::Command;

// Two VMs on one ext4 would destroy it, so the lock lives as long as this does.
pub(super) struct Drive {
    directory: PathBuf,
    _lock: File,
}
impl Drive {
    pub(super) fn take(directory: PathBuf) -> std::result::Result<Self, Error> {
        let lock = File::open(&directory).map_err(Error::DriveIo)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Error::Drive(Fault::Held),
            TryLockError::Error(error) => Error::DriveIo(error),
        })?;
        Ok(Self {
            directory,
            _lock: lock,
        })
    }
    pub(super) async fn prepare(&self, mib: NonZeroU32) -> Result<PathBuf> {
        let drive = self.directory.join(FILE);
        if tokio::fs::try_exists(&drive).await? {
            repair(&drive).await?;
            return Ok(drive);
        }
        // Only a finished filesystem gets the name that a later start trusts.
        let unfinished = self.directory.join(format!("{FILE}.new"));
        match tokio::fs::remove_file(&unfinished).await {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        format(&unfinished, mib).await?;
        tokio::fs::rename(unfinished, &drive).await?;
        Ok(drive)
    }
}
pub(super) async fn format(path: &Path, mib: NonZeroU32) -> Result<()> {
    let file = shared_file(path, &[]).await?;
    file.set_len(u64::from(mib.get()) * 1024 * 1024).await?;
    drop(file);
    let status = Command::new("mkfs.ext4")
        .args(["-q", "-F", "-O", "^orphan_file"])
        .arg(path)
        .kill_on_drop(true)
        .status()
        .await?;
    if !status.success() {
        return Err(Error::Command {
            program: "mkfs.ext4",
            status,
        }
        .into());
    }
    Ok(())
}
// The guest wrote this disk, so what reads it has no privilege.
async fn repair(drive: &Path) -> Result<()> {
    let status = Command::new("setpriv")
        .args(["--reuid", "1000", "--regid", "1000", "--clear-groups"])
        .args(["--inh-caps=-all", "--no-new-privs", "--", "e2fsck", "-y"])
        .arg(drive)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await?;
    verdict(status)
}
// e2fsck: 1 and 2 are repairs; 4 is damage it left, and 8 a filesystem it could not even open.
fn verdict(status: std::process::ExitStatus) -> Result<()> {
    match status.code() {
        Some(0..=3) => Ok(()),
        Some(4..=15) => Err(Error::Drive(Fault::Damaged).into()),
        _ => Err(Error::Command {
            program: "e2fsck",
            status,
        }
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn a_second_jail_is_refused_the_drive_until_the_first_lets_go() {
        let directory = tempfile::tempdir().unwrap();
        let first = Drive::take(directory.path().into()).unwrap();
        assert!(matches!(
            Drive::take(directory.path().into()),
            Err(Error::Drive(Fault::Held))
        ));
        drop(first);
        assert!(Drive::take(directory.path().into()).is_ok());
        assert!(matches!(
            Drive::take(directory.path().join("missing")),
            Err(Error::DriveIo(_))
        ));
    }

    #[test]
    fn only_a_disk_that_stays_broken_is_called_damaged() {
        let exit = |code| verdict(std::process::ExitStatus::from_raw(code << 8));
        for repaired in 0..=3 {
            assert!(exit(repaired).is_ok(), "{repaired}");
        }
        for broken in [4, 5, 8, 12] {
            let error = exit(broken).unwrap_err();
            assert!(matches!(
                error.downcast_ref(),
                Some(Error::Drive(Fault::Damaged))
            ));
        }
        for failed in [16, 32, 127] {
            let error = exit(failed).unwrap_err();
            assert!(matches!(error.downcast_ref(), Some(Error::Command { .. })));
        }
        let killed = verdict(std::process::ExitStatus::from_raw(9)).unwrap_err();
        assert!(matches!(killed.downcast_ref(), Some(Error::Command { .. })));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_disk_whose_making_was_interrupted_is_made_again() {
        let directory = tempfile::tempdir().unwrap();
        let unfinished = directory.path().join("scratch.ext4.new");
        std::fs::write(&unfinished, "half a filesystem").unwrap();
        let drive = Drive::take(directory.path().into()).unwrap();
        let made = drive.prepare(NonZeroU32::new(16).unwrap()).await.unwrap();
        assert_eq!(made, directory.path().join(FILE));
        assert_eq!(std::fs::metadata(&made).unwrap().len(), 16 << 20);
        assert!(!unfinished.exists());
        let status = Command::new("e2fsck")
            .arg("-fn")
            .arg(made)
            .stdout(Stdio::null())
            .status();
        assert!(status.await.unwrap().success());
    }
}
