use super::{Controller, Disk, Session, StoppedVm, budget, proxy};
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
    time::{SystemTime, UNIX_EPOCH},
};

const RECORD: &str = "drive.json";
// None is a drive anyone can start on: one is not finished, one is being deleted, and one makes way
// for the drive its name says, and comes back if that is never made.
const UNFINISHED: &str = ".new-";
const DELETED: &str = ".gone-";
const MOVED: &str = ".for-";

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

struct Found {
    stored: Vec<Stored>,
    // The size of each whose record cannot be read, if its file has it. They still take room.
    unread: Vec<Option<u64>>,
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

// A drive no jail is on, nor can be until this goes.
struct Locked {
    key: Key,
    directory: PathBuf,
    _lock: File,
}
impl Locked {
    // `at` is where the drive is now, `directory` where a start looks for it.
    fn take(key: Key, directory: PathBuf, at: &Path) -> Result<Self, Error> {
        let lock = File::open(at)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => Error::Held,
            TryLockError::Error(error) => Error::Io(error),
        })?;
        Ok(Self {
            key,
            directory,
            _lock: lock,
        })
    }
    fn delete(self, why: Why) -> Result<Deleted, Error> {
        let renamed = rename(&self.directory, DELETED)?;
        Ok(Deleted {
            drive: self,
            renamed,
            why,
        })
    }
    fn make_way(self, new: &Key) -> Result<Moved, Error> {
        let new = new.directory();
        let renamed = rename(&self.directory, &format!("{MOVED}{new}-"))?;
        Ok(Moved {
            new: self.directory.with_file_name(new),
            drive: self,
            renamed,
        })
    }
}
fn rename(from: &Path, prefix: &str) -> io::Result<PathBuf> {
    let to = from.with_file_name(format!("{prefix}{}", uuid::Uuid::new_v4()));
    fs::rename(from, &to)?;
    Ok(to)
}
// Out of the way of a new drive, and deleted only once that exists. Dropped before then, it waits for
// `Drives::open`, as it does when the runner dies.
#[must_use]
pub(super) struct Moved {
    drive: Locked,
    renamed: PathBuf,
    new: PathBuf,
}
impl Moved {
    fn is_for_its_own_vm(&self) -> bool {
        self.drive.directory == self.new
    }
    pub(super) fn delete(self) -> Option<Deleted> {
        let why = if self.is_for_its_own_vm() {
            Why::Image
        } else {
            Why::Room
        };
        match rename(&self.renamed, DELETED) {
            Ok(renamed) => Some(Deleted {
                drive: self.drive,
                renamed,
                why,
            }),
            Err(error) => {
                left_alone(&self.renamed, &error.into());
                None
            }
        }
    }
    fn unless_exists(self, newer: &Path) -> Option<Self> {
        match newer.try_exists() {
            Ok(false) => return Some(self),
            Ok(true) => {
                if let Some(deleted) = self.delete() {
                    deleted.clear();
                }
            }
            Err(error) => left_alone(&self.renamed, &error.into()),
        }
        None
    }
    pub(super) fn restore(self) {
        if let Err(error) = fs::rename(&self.renamed, &self.drive.directory) {
            tracing::error!(name: "vm_runner.drive.restore_failed", target: crate::config::Category::VmLifecycle.target(), {
                telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                directory = %self.renamed.display(),
                %error,
            }, "a drive kept from deletion has the wrong name; the next start puts it back, or deletes it if there is a newer one");
        }
    }
}
// The drive whose own name the new one was to take goes back last. While that name is free, a restart
// knows that the new one was never made.
pub(super) fn in_order_of_return(mut moved: Vec<Moved>) -> Vec<Moved> {
    moved.sort_by_key(Moved::is_for_its_own_vm);
    moved
}
// Renamed away, so no start finds it. Its blocks go when it is cleared, outside the registry's lock.
#[must_use]
pub(super) struct Deleted {
    drive: Locked,
    renamed: PathBuf,
    why: Why,
}
impl Deleted {
    pub(super) fn clear(self) {
        let key = &self.drive.key;
        tracing::info!(name: "vm_runner.drive.deleted", target: crate::config::Category::VmLifecycle.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
            vm_runner.subject = %key.owner,
            vm_runner.profile = %key.profile,
            vm_runner.name = %key.name,
            reason = self.why.label(),
        }, "drive deleted");
        clear(&self.renamed);
    }
}
fn clear(renamed: &Path) {
    if let Err(error) = fs::remove_dir_all(renamed) {
        tracing::warn!(name: "vm_runner.drive.clear_failed", target: crate::config::Category::VmLifecycle.target(), {
            telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
            %error,
        }, "a deleted drive's files remain until the next start");
    }
}

// The directory is the only record of a stopped VM, and its names say what a runner that died had
// left to do. Callers hold the registry's lock from a decision to its rename.
pub(super) struct Drives {
    root: PathBuf,
}
impl Drives {
    pub(super) fn open(root: &Path) -> Result<Self, Error> {
        let mut moved = Vec::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with(UNFINISHED) || name.starts_with(DELETED) {
                clear(&entry.path());
            } else if let Some((new, _)) = name
                .strip_prefix(MOVED)
                .and_then(|name| name.split_once('-'))
                .filter(|(new, _)| is_drive(new))
            {
                match Self::moved(entry.path(), root.join(new)) {
                    Ok(drive) => moved.push(drive),
                    Err(error) => left_alone(&entry.path(), &error),
                }
            }
        }
        // All are asked before the first goes back, which may be what another made way for.
        let waiting = moved
            .into_iter()
            .filter_map(|drive| {
                let new = drive.new.clone();
                drive.unless_exists(&new)
            })
            .collect();
        for drive in in_order_of_return(waiting) {
            let own = drive.drive.directory.clone();
            if let Some(drive) = drive.unless_exists(&own) {
                drive.restore();
            }
        }
        Ok(Self { root: root.into() })
    }
    fn moved(renamed: PathBuf, new: PathBuf) -> Result<Moved, Error> {
        let key = Self::record(&renamed)?.vm;
        let directory = renamed.with_file_name(key.directory());
        Ok(Moved {
            drive: Locked::take(key, directory, &renamed)?,
            renamed,
            new,
        })
    }
    pub(super) fn directory(&self, key: &Key) -> PathBuf {
        self.root.join(key.directory())
    }
    fn record(directory: &Path) -> Result<Record, Error> {
        Ok(serde_json::from_slice(&fs::read(directory.join(RECORD))?)?)
    }
    fn read(directory: &Path) -> Result<Stored, Error> {
        let Record {
            vm: key,
            image,
            disk,
        } = Self::record(directory)?;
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
            used: fs::metadata(directory.join(RECORD))?.modified()?,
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
    // The drive a pod left by an earlier runner was given, and its size if that can be read.
    // `of_pod` is whose the pod says it is, for when the record cannot be read.
    pub(super) fn given(
        &self,
        directory: &Path,
        of_pod: Option<Key>,
    ) -> Option<(Key, Option<u64>)> {
        if directory.parent() != Some(&self.root) || matches!(directory.try_exists(), Ok(false)) {
            return None;
        }
        match Self::read(directory) {
            Ok(stored) => Some((stored.key, Some(stored.disk))),
            Err(error) => {
                left_alone(directory, &error);
                let key = of_pod.filter(|key| self.directory(key) == directory)?;
                Some((key, file_mib(directory)))
            }
        }
    }
    fn all(&self) -> Result<Found, Error> {
        let mut found = Found {
            stored: Vec::new(),
            unread: Vec::new(),
        };
        for entry in fs::read_dir(&self.root)? {
            let directory = entry?.path();
            if !directory
                .file_name()
                .is_some_and(|name| is_drive(&name.to_string_lossy()))
            {
                continue;
            }
            match Self::read(&directory) {
                Ok(drive) => found.stored.push(drive),
                Err(error) => {
                    left_alone(&directory, &error);
                    found.unread.push(file_mib(&directory));
                }
            }
        }
        Ok(found)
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
    pub(super) fn touch(&self, key: &Key, used: SystemTime) -> io::Result<()> {
        File::open(self.directory(key).join(RECORD))?.set_modified(used)
    }
    fn lock(&self, key: &Key) -> Result<Locked, Error> {
        let directory = self.directory(key);
        Locked::take(key.clone(), directory.clone(), &directory)
    }
    pub(super) fn delete(&self, key: &Key, why: Why) -> Result<Deleted, Error> {
        self.lock(key)?.delete(why)
    }
    pub(super) fn make_way(&self, key: &Key, new: &Key) -> Result<Moved, Error> {
        self.lock(key)?.make_way(new)
    }
}
fn is_drive(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}
// The jail gives the file its full length before the name.
fn file_mib(directory: &Path) -> Option<u64> {
    let file = fs::metadata(directory.join(FILE)).ok()?;
    Some(file.len().div_ceil(1 << 20))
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
    // The record's time is when the VM was last used. It is written as requests come and go, because
    // a pod can end while no runner is there to say so.
    pub(super) fn record_use(&self, vm: &Session) {
        let (Some(drives), Some(drive)) = (&self.drives, &vm.drive) else {
            return;
        };
        match drives.touch(&drive.key, SystemTime::now()) {
            Ok(()) => {}
            // The first start has not made it yet.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(name: "vm_runner.drive.use_not_recorded", target: crate::config::Category::VmLifecycle.target(), {
                    telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmLifecycle),
                    vm_runner.session_id = %vm.body.session_id,
                    %error,
                }, "a drive's last use was not recorded, so it may be deleted for room too early");
            }
        }
    }
    // Makes the drive of a VM about to start, and then deletes the ones that made way for it.
    pub(super) fn attach(&self, session_key: &str) -> Result<(), proxy::Error> {
        let Some(drives) = &self.drives else {
            return Ok(());
        };
        let deleted: Vec<_> = {
            let sessions = self.sessions.lock().expect("session registry poisoned");
            let session = sessions
                .get(session_key)
                .filter(|s| !s.is_retiring())
                .ok_or(proxy::Error::Boot("session retiring"))?;
            let Some(drive) = &session.drive else {
                return Ok(());
            };
            let mut moved = Vec::new();
            if let Err(error) = self.make_ready(drives, &sessions, drive, &mut moved) {
                in_order_of_return(moved)
                    .into_iter()
                    .for_each(Moved::restore);
                return Err(error);
            }
            moved.into_iter().filter_map(Moved::delete).collect()
        };
        deleted.into_iter().for_each(Deleted::clear);
        Ok(())
    }
    pub(super) fn make_ready(
        &self,
        drives: &Drives,
        sessions: &Sessions,
        drive: &Attached,
        moved: &mut Vec<Moved>,
    ) -> Result<(), proxy::Error> {
        let key = &drive.key;
        let profile = self
            .config
            .profiles
            .get(&key.profile)
            .ok_or(proxy::Error::Boot("profile unavailable"))?;
        if let Some(stored) = drives.find(key)? {
            if !stored.is_outdated(&self.config) {
                return Ok(());
            }
            moved.push(drives.make_way(key, key)?);
        }
        self.make_room(drives, sessions, drive, moved)?;
        drives.create(key, &profile.image, drive.disk)?;
        Ok(())
    }
    // Only drives that exist take room. A VM that was admitted and has made none may never start.
    pub(super) fn make_room(
        &self,
        drives: &Drives,
        sessions: &Sessions,
        new: &Attached,
        moved: &mut Vec<Moved>,
    ) -> Result<(), proxy::Error> {
        let needed = new.disk;
        let most = self.config.budget.disks_mib();
        let fits = |held: u64| held.saturating_add(needed) <= most;
        let Found { stored, unread } = drives.all()?;
        let (attached, mut stopped): (Vec<_>, Vec<_>) = stored
            .into_iter()
            .partition(|drive| is_attached(sessions, &drive.key));
        // One of unknown size may take all the room there is.
        let unread = unread.into_iter().map(|disk| disk.unwrap_or(most));
        let mut held = attached
            .iter()
            .map(|drive| drive.disk)
            .chain(unread)
            .fold(0, u64::saturating_add);
        let mut total = stopped
            .iter()
            .map(|drive| drive.disk)
            .fold(held, u64::saturating_add);
        if fits(total) {
            return Ok(());
        }
        let left = |drive: &Stored, error| left_alone(&drives.directory(&drive.key), &error);
        stopped.sort_by_key(|drive| drive.used);
        let mut locked = Vec::new();
        for drive in stopped {
            match drives.lock(&drive.key) {
                Ok(lock) => locked.push((drive, lock)),
                Err(error) => {
                    left(&drive, error);
                    held = held.saturating_add(drive.disk);
                }
            }
        }
        let refused = |held| proxy::Error::Quota(budget::Full::of_disks(most, held, needed));
        if !fits(held) {
            return Err(refused(held));
        }
        for (drive, lock) in locked {
            if fits(total) {
                break;
            }
            match lock.make_way(&new.key) {
                Ok(renamed) => {
                    moved.push(renamed);
                    total -= drive.disk;
                }
                Err(error) => left(&drive, error),
            }
        }
        if !fits(total) {
            return Err(refused(total));
        }
        Ok(())
    }
    // The VM's pod is gone and its entry is out of the registry, whose lock the caller still holds.
    pub(super) fn detach(
        &self,
        sessions: &Sessions,
        ended: &Session,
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
        for stored in drives.all()?.stored {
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
            .map_or_else(|_logged| Vec::new(), |found| found.stored);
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
