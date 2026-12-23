use super::State;
use crate::{
    files::{self, Directory, Refused},
    guest::files::{Copy, CopyReply},
    jail::client,
};
use poem::{Body, IntoResponse, http::StatusCode};
use poem_openapi::{
    ApiResponse, OpenApi, ResponseContent,
    param::{Header, Query},
    payload::{Binary, Json},
};
use std::{path::PathBuf, sync::Arc};

#[derive(ResponseContent)]
enum Content {
    File(Binary<Body>),
    Directory(Json<Directory>),
}
#[derive(ApiResponse)]
enum Sent {
    #[oai(status = 200)]
    Ok(
        Content,
        #[oai(header = "sha256")] Option<String>,
        #[oai(header = "Content-Length")] Option<u64>,
    ),
}
#[derive(ApiResponse)]
enum Received {
    #[oai(status = 204)]
    Written,
}
impl From<client::Error> for Refused {
    fn from(error: client::Error) -> Self {
        Self::CopyFailed {
            error: error.to_string(),
        }
    }
}
impl poem::error::ResponseError for Refused {
    fn status(&self) -> StatusCode {
        Refused::status(self)
    }
    fn as_response(&self) -> poem::Response {
        poem::web::Json(self)
            .with_status(Refused::status(self))
            .into_response()
    }
}
async fn within_limit<T>(copy: impl Future<Output = Result<T, Refused>>) -> poem::Result<T> {
    Ok(tokio::time::timeout(files::LIMIT, copy)
        .await
        .map_err(poem::error::GatewayTimeout)??)
}

pub(crate) struct Api;
#[OpenApi]
impl Api {
    #[oai(path = "/files", method = "get")]
    async fn send(
        &self,
        state: poem::web::Data<&Arc<State>>,
        path: Query<String>,
        #[oai(name = "maxBytes")] max_bytes: Query<u64>,
    ) -> poem::Result<Sent> {
        let copy = Copy::Out {
            path: PathBuf::from(path.0),
            max_bytes: max_bytes.0,
        };
        within_limit(async {
            match state.guest.copy(&copy).await? {
                (CopyReply::File { bytes, sha256 }, guest) => Ok(Sent::Ok(
                    Content::File(Binary(files::body(guest, bytes, ()))),
                    Some(sha256),
                    Some(bytes),
                )),
                (CopyReply::Directory(entries), _) => {
                    Ok(Sent::Ok(Content::Directory(Json(entries)), None, None))
                }
                (CopyReply::NotExecuted(refused), _) => Err(refused),
                (CopyReply::Ready | CopyReply::Written, _) => Err(client::Error::Copy.into()),
            }
        })
        .await
    }
    #[oai(path = "/files", method = "put")]
    async fn receive(
        &self,
        state: poem::web::Data<&Arc<State>>,
        path: Query<String>,
        #[oai(name = "Content-Length")] bytes: Header<u64>,
        body: Binary<Body>,
    ) -> poem::Result<Received> {
        let copy = Copy::In {
            path: PathBuf::from(path.0),
            bytes: bytes.0,
        };
        within_limit(async {
            let mut guest = match state.guest.copy(&copy).await? {
                (CopyReply::Ready, guest) => guest,
                (CopyReply::NotExecuted(refused), _) => return Err(refused),
                _ => return Err(client::Error::Copy.into()),
            };
            // Leaving early closes the connection, and the guest then drops what it has of the file.
            tokio::io::copy(&mut body.0.into_async_read(), &mut guest)
                .await
                .map_err(client::Error::Io)?;
            // The guest has every byte by now, so it may have replaced the file.
            let confirmed = client::reply(&mut guest).await;
            match confirmed.map_err(|error| Refused::Unconfirmed {
                error: error.to_string(),
            })? {
                CopyReply::Written => Ok(Received::Written),
                CopyReply::NotExecuted(refused) => Err(refused),
                _ => Err(client::Error::Copy.into()),
            }
        })
        .await
    }
}
