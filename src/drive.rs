use serde::{Deserialize, Serialize};

// A VM's writable ext4, in its own directory on the machine or in the pod's runtime volume.
pub(crate) const FILE: &str = "scratch.ext4";
pub(crate) const MOUNT: &str = "/drive";

// What the jail leaves as its termination message when it cannot use the drive it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Fault {
    #[error("an earlier VM still holds the disk")]
    Held,
    #[error("the disk is damaged and could not be repaired")]
    Damaged,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Report {
    pub(crate) drive: Fault,
}
