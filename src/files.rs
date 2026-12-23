use poem::{Body, http::StatusCode};
use poem_openapi::Object;
use serde::{Deserialize, Serialize};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const LIMIT: Duration = Duration::from_secs(240);
const CHUNK: usize = 64 * 1024;

#[derive(Debug, PartialEq, Object, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub(crate) name: String,
    #[serde(rename = "type")]
    #[oai(rename = "type")]
    pub(crate) kind: Kind,
    pub(crate) bytes: u64,
}
#[derive(Debug, PartialEq, poem_openapi::Enum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[oai(rename_all = "snake_case")]
pub(crate) enum Kind {
    File,
    Directory,
    Link,
    Other,
}
#[derive(Debug, Default, PartialEq, Object, Serialize, Deserialize)]
pub(crate) struct Directory {
    pub(crate) entries: Vec<Entry>,
}

// Why a copy did not happen, from the guest's worker through the jail to the controller.
#[derive(Debug, PartialEq, thiserror::Error, Serialize, Deserialize)]
#[serde(
    tag = "reason",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub(crate) enum Refused {
    #[error("there is no such file or directory in the VM; GET a directory to list it")]
    NotFound,
    #[error("the guest user has no permission for this path; use one it owns, such as /home/jail")]
    Forbidden,
    #[error("this path is not a regular file; name a file")]
    NotAFile,
    #[error(
        "the file is {bytes} bytes and a copy may be at most {max_bytes}; split or compress it"
    )]
    FileTooLarge { bytes: u64, max_bytes: u64 },
    #[error("the directory has too many entries to list; run ls in the VM")]
    DirectoryTooLarge,
    #[error("the VM's disk is full; delete something and copy again")]
    DiskFull,
    #[error("the copy failed in the VM ({error}); send it again")]
    CopyFailed { error: String },
    #[error("the VM did not confirm the copy ({error}); look at the file before you send it again")]
    Unconfirmed { error: String },
    #[error("the guest image is too old to copy files; its operator has to update it")]
    // What an agent without the copy operations answers.
    #[serde(rename = "invalid_request")]
    GuestTooOld,
}
impl Refused {
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Forbidden => "forbidden",
            Self::NotAFile => "not_a_file",
            Self::FileTooLarge { .. } => "file_too_large",
            Self::DirectoryTooLarge => "directory_too_large",
            Self::DiskFull => "disk_full",
            Self::CopyFailed { .. } => "copy_failed",
            Self::Unconfirmed { .. } => "unconfirmed",
            Self::GuestTooOld => "guest_too_old",
        }
    }
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotAFile | Self::DirectoryTooLarge => StatusCode::BAD_REQUEST,
            Self::FileTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::DiskFull => StatusCode::INSUFFICIENT_STORAGE,
            Self::CopyFailed { .. } | Self::Unconfirmed { .. } => StatusCode::BAD_GATEWAY,
            Self::GuestTooOld => StatusCode::NOT_IMPLEMENTED,
        }
    }
}
impl From<io::Error> for Refused {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Self::NotFound,
            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => Self::Forbidden,
            io::ErrorKind::IsADirectory => Self::NotAFile,
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => Self::DiskFull,
            _ => Self::CopyFailed {
                error: error.to_string(),
            },
        }
    }
}

pub(crate) fn content_length(headers: &poem::http::HeaderMap) -> Option<u64> {
    headers.get("Content-Length")?.to_str().ok()?.parse().ok()
}

// A copy that breaks off ends in an error, never in a body that is only shorter. `held` goes with the body.
pub(crate) fn body<T: Send + 'static>(
    reader: impl AsyncRead + Unpin + Send + 'static,
    bytes: u64,
    held: T,
) -> Body {
    Body::from_bytes_stream(futures_util::stream::try_unfold(
        (reader, bytes, held),
        |(mut reader, left, held)| async move {
            if left == 0 {
                return Ok::<_, io::Error>(None);
            }
            let mut chunk = vec![0; CHUNK.min(usize::try_from(left).unwrap_or(CHUNK))];
            let read = reader.read(&mut chunk).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            chunk.truncate(read);
            Ok(Some((chunk, (reader, left - read as u64, held))))
        },
    ))
}
