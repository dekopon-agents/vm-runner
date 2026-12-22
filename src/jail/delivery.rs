use crate::{
    config::Requirements,
    preconditions::{self, Stage},
};
use std::path::Path;
use tokio::sync::{Mutex, oneshot};

pub(crate) struct Gate {
    pub session: String,
    required: Requirements,
    sender: Mutex<Option<oneshot::Sender<Delivery>>>,
}
pub(super) struct Delivery {
    entries: Vec<preconditions::Entry>,
    written: oneshot::Sender<()>,
}

impl Gate {
    pub(super) fn new(
        session: &str,
        required: Requirements,
    ) -> (Self, oneshot::Receiver<Delivery>) {
        let (sender, receiver) = oneshot::channel();
        (
            Self {
                session: session.into(),
                required,
                sender: Mutex::new(Some(sender)),
            },
            receiver,
        )
    }

    pub async fn waiting(&self) -> bool {
        self.sender.lock().await.is_some()
    }

    pub(super) async fn accept(&self, headers: &hyper::HeaderMap) -> poem::Result<()> {
        use poem::{Error, http::StatusCode};
        if headers
            .get(preconditions::SESSION)
            .is_none_or(|id| id != self.session.as_str())
        {
            return Err(Error::from_status(StatusCode::CONFLICT));
        }
        let entries = preconditions::verify(
            &self.required,
            headers,
            Stage::Deliver,
            jsonwebtoken::get_current_timestamp(),
        )
        .map_err(|failures| {
            tracing::Span::current().record("error", tracing::field::debug(failures));
            Error::from_status(StatusCode::BAD_REQUEST)
        })?;
        let (written, ack) = oneshot::channel();
        let sender = self
            .sender
            .lock()
            .await
            .take()
            .ok_or_else(|| Error::from_status(StatusCode::CONFLICT))?;
        if sender.send(Delivery { entries, written }).is_err() {
            return Err(Error::from_status(StatusCode::SERVICE_UNAVAILABLE));
        }
        ack.await.map_err(poem::error::InternalServerError)
    }
}

impl Delivery {
    pub(super) async fn wait(
        receiver: oneshot::Receiver<Self>,
        seconds: u64,
        work: &Path,
    ) -> super::Result<()> {
        let delivery =
            tokio::time::timeout(std::time::Duration::from_secs(seconds), receiver).await??;
        delivery.write(work).await
    }

    pub(super) async fn write(self, work: &Path) -> super::Result<()> {
        let mut bytes = Vec::new();
        for entry in self.entries {
            bytes.extend_from_slice(entry.name.as_bytes());
            bytes.push(b' ');
            bytes.extend_from_slice(entry.value.as_bytes());
            bytes.push(b'\n');
        }
        bytes.push(b'\n');
        bytes.resize(bytes.len().div_ceil(4096) * 4096, 0);
        super::shared_file(&work.join("preconditions"), &bytes).await?;
        self.written
            .send(())
            .map_err(|()| super::Error::DeliveryClosed)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preconditions::tests::{entry, header, required};

    #[tokio::test(start_paused = true)]
    async fn precondition_timeout_closes_delivery_without_creating_the_drive() {
        let dir = tempfile::tempdir().unwrap();
        let (gate, receiver) = Gate::new("session", required());
        let start = tokio::time::Instant::now();
        let err = Delivery::wait(receiver, 2, dir.path()).await.unwrap_err();
        assert!(err.is::<tokio::time::error::Elapsed>());
        assert_eq!(start.elapsed().as_secs(), 2);
        let exp = jsonwebtoken::get_current_timestamp() + 120;
        let mut headers = hyper::HeaderMap::new();
        headers.insert(preconditions::SESSION, "session".parse().unwrap());
        headers.insert(
            preconditions::HEADER,
            header(&serde_json::json!([entry("one", exp), entry("two", exp)]))
                .parse()
                .unwrap(),
        );
        assert_eq!(
            gate.accept(&headers).await.unwrap_err().status(),
            poem::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert!(!dir.path().join("preconditions").exists());
    }
}
