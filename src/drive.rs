use serde::{Deserialize, Serialize};

pub(crate) const FILE: &str = "scratch.ext4";
pub(crate) const MOUNT: &str = "/drive";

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
