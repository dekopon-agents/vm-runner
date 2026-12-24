use crate::guest::{
    self, Request,
    files::{Copy, CopyReply},
};
use serde::{Serialize, de::DeserializeOwned};
use std::{path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("guest transport: {0}")]
    Io(#[from] std::io::Error),
    #[error("guest frame: {0}")]
    Frame(#[from] guest::Error),
    #[error("invalid guest response")]
    Reply(#[from] serde_json::Error),
    #[error("the guest answered a copy out of turn")]
    Copy,
    #[error("invalid vsock handshake")]
    Handshake,
    #[error("guest exchange deadline")]
    Deadline,
    #[error("guest did not confirm the required precondition files")]
    Preconditions(crate::preconditions::Unconfirmed),
}
pub(super) type Connection = BufReader<UnixStream>;
pub(super) struct Guest {
    path: PathBuf,
}
impl Guest {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path }
    }
    async fn ask<T: DeserializeOwned>(
        &self,
        request: &impl Serialize,
    ) -> Result<(T, Connection), Error> {
        let mut stream = BufReader::new(UnixStream::connect(&self.path).await?);
        stream.write_all(b"CONNECT 1024\n").await?;
        let mut hello = Vec::new();
        (&mut stream).take(64).read_until(b'\n', &mut hello).await?;
        if !hello.starts_with(b"OK ") || !hello.ends_with(b"\n") {
            return Err(Error::Handshake);
        }
        guest::write_frame(&mut stream, request).await?;
        Ok((reply(&mut stream).await?, stream))
    }
    #[expect(
        clippy::map_err_ignore,
        reason = "Elapsed adds no cause; the owning operation records the typed deadline once"
    )]
    pub(super) async fn call<T: DeserializeOwned>(
        &self,
        request: &Request,
        deadline: Duration,
    ) -> Result<T, Error> {
        tokio::time::timeout(deadline, self.ask(request))
            .await
            .map_err(|_| Error::Deadline)?
            .map(|(reply, _closed)| reply)
    }
    pub(super) async fn settle(&self, deadline: Duration) -> Result<(), Error> {
        #[derive(serde::Deserialize)]
        struct Settled {
            #[serde(rename = "ok")]
            _ok: bool,
        }
        let Settled { .. } = self.call(&Request::Settle, deadline).await?;
        Ok(())
    }
    pub(super) async fn copy(&self, copy: &Copy) -> Result<(CopyReply, Connection), Error> {
        self.ask(copy).await
    }
    #[expect(
        clippy::map_err_ignore,
        reason = "Elapsed adds no cause; the boot phase records the typed deadline once"
    )]
    pub(super) async fn ready_with(&self, required: &[String]) -> Result<(), Error> {
        #[derive(serde::Deserialize)]
        struct Pong {
            ok: bool,
            #[serde(default)]
            preconditions: Vec<String>,
        }
        tokio::time::timeout(Duration::from_secs(30), async {
            let mut probe = tokio::time::interval(Duration::from_millis(100));
            loop {
                probe.tick().await;
                if let Ok(Pong {
                    ok: true,
                    preconditions,
                }) = self.call(&Request::Ping, Duration::from_secs(1)).await
                {
                    if preconditions != required {
                        return Err(Error::Preconditions(
                            crate::preconditions::Unconfirmed::files(required, &preconditions),
                        ));
                    }
                    break;
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| Error::Deadline)?
    }
}
pub(super) async fn reply<T: DeserializeOwned>(stream: &mut Connection) -> Result<T, Error> {
    Ok(serde_json::from_slice(&guest::read_frame(stream).await?)?)
}
