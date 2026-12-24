use super::{Controller, Disk, Session, StoppedVm, proxy};
use crate::{
    config::{Config, Profile, Shape, digest},
    drive::FILE,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File, TryLockError},
    io::{self, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const RECORD: &str = "drive.json";
// Neither holds a drive anyone can start on: one is not finished, the other is being deleted.
const UNFINISHED: &str = ".new-";
const DELETED: &str = ".gone-";

#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("unreadable {RECORD}: {0}")]
    Record(#[from] serde_json::Error),
    #[error("{RECORD} names another VM")]
    Foreign,
    #[error("a VM still holds it")]
    Held,
}

// Whose drive it is. The runner knows its caller only as a service account; `of` is the one place
// that says so.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Key {
    owner: String,
    pub(super) profile: String,
    pub(super) name: String,
}
impl Key {
    pub(super) fn of(subject: &str, profile: &str, name: &str) -> Self {
        Self {
            owner: subject.into(),
            profile: profile.into(),
            name: name.into(),
        }
    }
    pub(super) fn is_owned_by(&self, subject: &str) -> bool {
        self.owner == subject
    }
    fn directory(&self) -> String {
        let mut hash = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        for part in [&self.owner, &self.profile, &self.name] {
            hash.update(&(part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        let hash = hash.finish();
        hash.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    vm: Key,
    image: String,
    #[serde(rename = "diskMiB")]
    disk: u64,
}

pub(super) struct Stored {
    pub(super) key: Key,
    image: String,
    // What it may grow to, set when it was made.
    pub(super) disk: u64,
    used: SystemTime,
}
impl Stored {
    pub(super) fn is_outdated(&self, config: &Config) -> bool {
        config
            .profiles
            .get(&self.key.profile)
            .is_some_and(|profile| digest(&profile.image) != self.image)
    }
    pub(super) fn last_used(&self) -> u64 {
        self.used
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Then {
    Keep,
    Delete,
}
// The drive a VM's registry entry has for as long as the entry lives.
#[derive(Clone)]
pub(super) struct Attached {
    pub(super) key: Key,
    pub(super) disk: u64,
    // An earlier VM used it, so there may be files to copy out.
    pub(super) kept: bool,
    pub(super) then: Then,
}

#[derive(Clone, Copy)]
pub(super) enum Why {
    Closed,
    Room,
    Image,
}
impl Why {
    const fn label(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Room => "room",
            Self::Image => "image_changed",
        }
    }
}

// Renamed away, so no start finds it. Its blocks go when it is cleared, outside the registry's lock.
#[must_use]
pub(super) struct Deleted(PathBuf);
impl Deleted {
    pub(super) fn clear(self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            tracing::warn!(name: "vm_runner.drive.clear_failed", target: crate::config::Category::VmLifecycle.target(), {
                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                %error,
            }, "a deleted drive's files remain until the next start");
        }
    }
}

// The directory is the only record of a stopped VM, so a runner that dies at any point leaves
// nothing to reconcile. Callers hold the registry's lock from a decision to its rename.
pub(super) struct Drives {
    root: PathBuf,
}
impl Drives {
    pub(super) fn open(root: &Path) -> Result<Self, Error> {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(UNFINISHED) || name.starts_with(DELETED) {
                Deleted(entry.path()).clear();
            }
        }
        Ok(Self { root: root.into() })
    }
    pub(super) fn directory(&self, key: &Key) -> PathBuf {
        self.root.join(key.directory())
    }
    fn read(directory: &Path) -> Result<Stored, Error> {
        let path = directory.join(RECORD);
        let Record {
            vm: key,
            image,
            disk,
        } = serde_json::from_slice(&fs::read(&path)?)?;
        if directory
            .file_name()
            .is_none_or(|name| name != key.directory().as_str())
        {
            return Err(Error::Foreign);
        }
        Ok(Stored {
            key,
            image,
            disk,
            used: fs::metadata(path)?.modified()?,
        })
    }
    pub(super) fn find(&self, key: &Key) -> Result<Option<Stored>, Error> {
        let directory = self.directory(key);
        if !directory.try_exists()? {
            return Ok(None);
        }
        let stored = Self::read(&directory)?;
        if stored.key != *key {
            return Err(Error::Foreign);
        }
        Ok(Some(stored))
    }
    // The drive a pod left by an earlier runner was given.
    pub(super) fn at(&self, directory: &Path) -> Option<Stored> {
        (directory.parent() == Some(&self.root))
            .then(|| Self::read(directory))?
            .inspect_err(|error| left_alone(directory, error))
            .ok()
    }
    pub(super) fn all(&self) -> Result<Vec<Stored>, Error> {
        let mut stored = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let path = entry?.path();
            let is_drive = path.file_name().is_some_and(|name| {
                name.len() == 64 && name.as_encoded_bytes().iter().all(u8::is_ascii_hexdigit)
            });
            if !is_drive {
                continue;
            }
            match Self::read(&path) {
                Ok(drive) => stored.push(drive),
                Err(error) => left_alone(&path, &error),
            }
        }
        Ok(stored)
    }
    pub(super) fn used_mib(&self, key: &Key) -> u64 {
        fs::metadata(self.directory(key).join(FILE))
            .map_or(0, |file| bytes(&file).div_ceil(1 << 20))
    }
    pub(super) fn create(&self, key: &Key, image: &str, disk: u64) -> Result<(), Error> {
        let unfinished = self
            .root
            .join(format!("{UNFINISHED}{}", uuid::Uuid::new_v4()));
        fs::create_dir(&unfinished)?;
        share(&unfinished)?;
        let mut record = File::create(unfinished.join(RECORD))?;
        record.write_all(&serde_json::to_vec(&Record {
            vm: key.clone(),
            image: digest(image).into(),
            disk,
        })?)?;
        record.sync_all()?;
        fs::rename(unfinished, self.directory(key))?;
        Ok(())
    }
    pub(super) fn touch(&self, key: &Key, used: u64) -> Result<(), Error> {
        let record = File::open(self.directory(key).join(RECORD))?;
        record.set_modified(UNIX_EPOCH + Duration::from_secs(used))?;
        Ok(())
    }
    pub(super) fn delete(&self, key: &Key, why: Why) -> Result<Deleted, Error> {
        let directory = self.directory(key);
        let lock = File::open(&directory)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Error::Held,
            TryLockError::Error(error) => Error::Io(error),
        })?;
        let deleted = self.root.join(format!("{DELETED}{}", uuid::Uuid::new_v4()));
        fs::rename(directory, &deleted)?;
        tracing::info!(name: "vm_runner.drive.deleted", target: crate::config::Category::VmLifecycle.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
            vm_runner.subject = %key.owner,
            vm_runner.profile = %key.profile,
            vm_runner.name = %key.name,
            reason = why.label(),
        }, "drive deleted");
        Ok(Deleted(deleted))
    }
}
fn left_alone(directory: &Path, error: &Error) {
    tracing::warn!(name: "vm_runner.drive.left_alone", target: crate::config::Category::VmLifecycle.target(), {
        telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
        directory = %directory.display(),
        %error,
    }, "a drive was left as it is");
}
// The jail makes the disk as root and then opens it as uid 1000, so new files take the directory's
// group. fsGroup does not reach a hostPath.
#[cfg(unix)]
fn share(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(directory, fs::Permissions::from_mode(0o2770))
}
#[cfg(not(unix))]
fn share(_directory: &Path) -> io::Result<()> {
    Ok(())
}
#[cfg(unix)]
fn bytes(file: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::blocks(file) * 512
}
#[cfg(not(unix))]
fn bytes(file: &fs::Metadata) -> u64 {
    file.len()
}

type Sessions = HashMap<String, Session>;
fn is_attached(sessions: &Sessions, key: &Key) -> bool {
    sessions.values().any(|vm| vm.is_on(key))
}
impl Controller {
    // What a new entry for this name takes. Its last VM must be gone first: two on one ext4 would
    // destroy it.
    pub(super) fn drive_for(
        &self,
        sessions: &Sessions,
        key: Key,
        profile: &Profile,
        shape: &Shape,
    ) -> Result<Option<Attached>, proxy::Error> {
        let Some(drives) = &self.drives else {
            return Ok(None);
        };
        if is_attached(sessions, &key) {
            return Err(proxy::Error::StillStopping);
        }
        let stored = drives
            .find(&key)?
            .filter(|stored| digest(&profile.image) == stored.image);
        Ok(Some(Attached {
            disk: stored
                .as_ref()
                .map_or(shape.disk.get().into(), |stored| stored.disk),
            kept: stored.is_some(),
            key,
            then: Then::Keep,
        }))
    }
    // Makes the drive of a VM about to start, deleting stopped ones for room.
    pub(super) fn attach(&self, session_key: &str) -> Result<(), proxy::Error> {
        let Some(drives) = &self.drives else {
            return Ok(());
        };
        let mut deleted = Vec::new();
        let ready = {
            let sessions = self.sessions.lock().expect("session registry poisoned");
            let session = sessions
                .get(session_key)
                .filter(|s| !s.is_retiring())
                .ok_or(proxy::Error::Boot("session retiring"))?;
            session.drive.as_ref().map_or(Ok(()), |drive| {
                self.make_ready(drives, &sessions, drive, &mut deleted)
            })
        };
        deleted.into_iter().for_each(Deleted::clear);
        ready
    }
    fn make_ready(
        &self,
        drives: &Drives,
        sessions: &Sessions,
        drive: &Attached,
        deleted: &mut Vec<Deleted>,
    ) -> Result<(), proxy::Error> {
        let key = &drive.key;
        let profile = self
            .config
            .profiles
            .get(&key.profile)
            .ok_or(proxy::Error::Boot("profile unavailable"))?;
        let mut stored = drives.find(key)?;
        if stored
            .as_ref()
            .is_some_and(|stored| stored.is_outdated(&self.config))
        {
            deleted.push(drives.delete(key, Why::Image)?);
            stored = None;
        }
        self.make_room(drives, sessions, deleted)?;
        match stored {
            Some(_) => drives.touch(key, super::now())?,
            None => drives.create(key, &profile.image, drive.disk)?,
        }
        Ok(())
    }
    fn make_room(
        &self,
        drives: &Drives,
        sessions: &Sessions,
        deleted: &mut Vec<Deleted>,
    ) -> Result<(), proxy::Error> {
        let mut stopped = drives.all()?;
        stopped.retain(|drive| !is_attached(sessions, &drive.key));
        stopped.sort_by_key(|drive| std::cmp::Reverse(drive.used));
        let running = sessions.values().map(Session::disk);
        let mut total: u64 = running.chain(stopped.iter().map(|drive| drive.disk)).sum();
        while total > self.config.budget.disks_mib() {
            let oldest = stopped
                .pop()
                .ok_or(proxy::Error::Boot("there is no room for its disk"))?;
            match drives.delete(&oldest.key, Why::Room) {
                Ok(renamed) => {
                    deleted.push(renamed);
                    total -= oldest.disk;
                }
                Err(error) => left_alone(&drives.directory(&oldest.key), &error),
            }
        }
        Ok(())
    }
    // The VM's pod is gone and its entry is out of the registry, whose lock the caller still holds.
    pub(super) fn detach(
        &self,
        sessions: &Sessions,
        ended: &Session,
        at: u64,
    ) -> Result<Option<Deleted>, Error> {
        let (Some(drives), Some(Attached { key, then, .. })) = (&self.drives, &ended.drive) else {
            return Ok(None);
        };
        // Of two pods found under one name, the one that stays keeps the drive.
        if is_attached(sessions, key) {
            return Ok(None);
        }
        // A start refused before its drive was made leaves none.
        let Some(stored) = drives.find(key)? else {
            return Ok(None);
        };
        if *then == Then::Delete {
            return drives.delete(key, Why::Closed).map(Some);
        }
        if stored.is_outdated(&self.config) {
            return drives.delete(key, Why::Image).map(Some);
        }
        drives.touch(key, ended.last_used(at))?;
        Ok(None)
    }
    pub(super) fn delete_stopped(
        &self,
        sessions: &Sessions,
        key: &Key,
    ) -> Result<Option<Deleted>, Error> {
        let Some(drives) = &self.drives else {
            return Ok(None);
        };
        if is_attached(sessions, key) || drives.find(key)?.is_none() {
            return Ok(None);
        }
        drives.delete(key, Why::Closed).map(Some)
    }
    pub(super) fn delete_outdated(&self) -> Result<(), Error> {
        let Some(drives) = &self.drives else {
            return Ok(());
        };
        let sessions = self.sessions.lock().expect("session registry poisoned");
        for stored in drives.all()? {
            if stored.is_outdated(&self.config) && !is_attached(&sessions, &stored.key) {
                match drives.delete(&stored.key, Why::Image) {
                    Ok(deleted) => deleted.clear(),
                    Err(error) => left_alone(&drives.directory(&stored.key), &error),
                }
            }
        }
        Ok(())
    }
    pub(super) fn stopped_vms(
        &self,
        sessions: &Sessions,
        subject: &str,
        now: u64,
    ) -> Option<Vec<StoppedVm>> {
        let drives = self.drives.as_ref()?;
        let stored = drives
            .all()
            .inspect_err(|error| left_alone(&drives.root, error))
            .unwrap_or_default();
        let mut stopped: Vec<_> = stored
            .into_iter()
            .filter(|drive| drive.key.is_owned_by(subject) && !is_attached(sessions, &drive.key))
            .map(|drive| StoppedVm {
                idle_seconds: now.saturating_sub(drive.last_used()),
                disk: Disk {
                    size: drive.disk,
                    used: drives.used_mib(&drive.key),
                },
                name: drive.key.name,
                profile: drive.key.profile,
            })
            .collect();
        stopped.sort_by(|a, b| (&a.profile, &a.name).cmp(&(&b.profile, &b.name)));
        Some(stopped)
    }
}
