use super::*;
use poem_openapi::{ResponseContent, payload::Binary};

#[derive(ResponseContent)]
enum Content {
    File(Binary<poem::Body>),
    Directory(Json<files::Directory>),
}
#[derive(ApiResponse)]
#[oai(bad_request_handler = "Self::invalid")]
enum Sent {
    #[oai(status = 200)]
    Ok(
        Content,
        #[oai(header = "sha256")] Option<String>,
        #[oai(header = "Content-Length")] Option<u64>,
    ),
    #[oai(status = 400)]
    Invalid(Json<Box<VmRefusal>>),
    #[oai(status = 401)]
    Unauthorized(Json<crate::Refusal>),
}
impl Sent {
    fn invalid(error: poem::Error) -> Self {
        Self::Invalid(Json(Box::new(Error::Invalid(error.to_string()).into())))
    }
}
#[derive(ApiResponse)]
#[oai(bad_request_handler = "Self::invalid")]
enum Received {
    #[oai(status = 204)]
    Written,
    #[oai(status = 400)]
    Invalid(Json<Box<VmRefusal>>),
    #[oai(status = 401)]
    Unauthorized(Json<crate::Refusal>),
}
impl Received {
    fn invalid(error: poem::Error) -> Self {
        Self::Invalid(Json(Box::new(Error::Invalid(error.to_string()).into())))
    }
}
struct Copying {
    vm: Arc<InUse>,
    _place: tokio::sync::OwnedSemaphorePermit,
    url: url::Url,
    left: Duration,
}
async fn refusal(response: reqwest::Response) -> Error {
    let status = response.status().as_u16();
    match json::<files::Refused>(response).await {
        Ok(refused) => refused.into(),
        Err(_not_a_refusal) => Error::jail(status),
    }
}
fn unconfirmed(error: Error) -> Error {
    match error {
        Error::Http { connect: false, .. } => files::Refused::Unconfirmed {
            error: error.to_string(),
        }
        .into(),
        error => error,
    }
}
impl Controller {
    fn max_file_bytes(&self) -> Result<u64, Error> {
        let jails = self.config.jails.as_ref().ok_or(Error::Unavailable)?;
        Ok(u64::from(jails.max_file_mib.get()) * 1_048_576)
    }
    async fn copying(
        self: &Arc<Self>,
        subject: &str,
        vm: &str,
        path: &str,
        purpose: Use,
        request: &poem::Request,
    ) -> Result<Copying, Error> {
        let caller = request.data::<Caller>().ok_or(Error::Protocol)?;
        let admitted = request.data::<Admitted>().ok_or(Error::Protocol)?;
        let ends = admitted.arrived + files::LIMIT;
        let claimed = self.admit(subject, vm, purpose, caller, ends).await?;
        let request = Request {
            vm: Arc::new(claimed),
            purpose,
            caller,
            ends,
            admitted,
        };
        let (place, starting) = timeout_at(request.ends, request.vm.line.copy(caller))
            .await
            .map_err(|_elapsed| Error::StillStarting)??;
        let address = self
            .ready(&request, &hyper::HeaderMap::new(), starting)
            .await?;
        let mut url = address.join("files")?;
        url.query_pairs_mut().append_pair("path", path);
        Ok(Copying {
            vm: request.vm,
            _place: place,
            url,
            left: request.ends.saturating_duration_since(Instant::now()),
        })
    }
    async fn copy_out(
        self: &Arc<Self>,
        subject: &str,
        vm: &str,
        path: &str,
        request: &poem::Request,
    ) -> Result<Sent, Error> {
        let max_bytes = self.max_file_bytes()?;
        let mut copying = self
            .copying(subject, vm, path, Use::CopyOut, request)
            .await?;
        copying
            .url
            .query_pairs_mut()
            .append_pair("maxBytes", &max_bytes.to_string());
        let response = self
            .request(
                &copying.vm.session,
                reqwest::Method::GET,
                copying.url.clone(),
                copying.left,
            )
            .await?
            .send()
            .await?;
        if response.status().as_u16() != 200 {
            return Err(refusal(response).await);
        }
        let Some(sha256) = response.headers().get("sha256") else {
            let entries = json(response).await?;
            return Ok(Sent::Ok(Content::Directory(Json(entries)), None, None));
        };
        let sha256 = sha256
            .to_str()
            .map_err(|_not_text| Error::Protocol)?
            .to_owned();
        let bytes = files::content_length(response.headers()).ok_or(Error::Protocol)?;
        if bytes > max_bytes {
            return Err(files::Refused::FileTooLarge { bytes, max_bytes }.into());
        }
        // Body polling does no tracing: synchronous span export stays on the admitted request worker.
        let body = poem::Body::from_bytes_stream(futures_util::stream::try_unfold(
            (response, copying),
            |(mut response, copying)| async move {
                let chunk = response.chunk().await.map_err(std::io::Error::other)?;
                Ok::<_, std::io::Error>(chunk.map(|chunk| (chunk, (response, copying))))
            },
        ));
        Ok(Sent::Ok(
            Content::File(Binary(body)),
            Some(sha256),
            Some(bytes),
        ))
    }
    async fn copy_in(
        self: &Arc<Self>,
        subject: &str,
        vm: &str,
        path: &str,
        body: poem::Body,
        request: &poem::Request,
    ) -> Result<(), Error> {
        let max_bytes = self.max_file_bytes()?;
        let bytes = files::content_length(request.headers())
            .or(body.is_empty().then_some(0))
            .ok_or(Error::LengthRequired)?;
        if bytes > max_bytes {
            return Err(files::Refused::FileTooLarge { bytes, max_bytes }.into());
        }
        let copying = self
            .copying(subject, vm, path, Use::CopyIn, request)
            .await?;
        let body: http_body_util::combinators::BoxBody<_, _> = body.into();
        let response = self
            .request(
                &copying.vm.session,
                reqwest::Method::PUT,
                copying.url.clone(),
                copying.left,
            )
            .await?
            .header("Content-Length", bytes)
            .header("Content-Type", "application/octet-stream")
            .body(reqwest::Body::wrap(body))
            .send()
            .await
            .map_err(|error| unconfirmed(error.into()))?;
        match response.status().as_u16() {
            204 => Ok(()),
            _ => Err(refusal(response).await),
        }
    }
}
fn copy_span() -> tracing::Span {
    tracing::info_span!(
        target: crate::config::Category::VmExec.target(), "vm_runner.copy",
        telemetry.detail = crate::telemetry::detail!(crate::config::Category::VmExec),
        vm_runner.session_id = tracing::field::Empty,
        error = tracing::field::Empty
    )
}
pub(crate) struct Api;
#[OpenApi]
impl Api {
    #[oai(path = "/v1/sessions/:vm/files", method = "get")]
    async fn copy_out(
        &self,
        request: &poem::Request,
        state: poem::web::Data<&Arc<crate::State>>,
        vm: Path<String>,
        /// The file's path. One that starts with a slash is absolute and any other is relative to
        /// /home/jail: `cart.csv`, `/artifacts/checkout.mp4`.
        path: Query<String>,
    ) -> Result<Sent, Refused> {
        let subject = match state.authenticate(request).await {
            Ok(s) => s,
            Err(r) => return Ok(Sent::Unauthorized(Json(r))),
        };
        let controller = controller(&state)?;
        async {
            match controller.copy_out(&subject, &vm, &path, request).await {
                Err(error) => {
                    failed(&error);
                    if error.status() == StatusCode::BAD_REQUEST {
                        return Ok(Sent::Invalid(Json(Box::new(error.into()))));
                    }
                    Err(error.into())
                }
                Ok(sent) => Ok(sent),
            }
        }
        .instrument(copy_span())
        .await
    }
    #[oai(path = "/v1/sessions/:vm/files", method = "put")]
    async fn copy_in(
        &self,
        request: &poem::Request,
        state: poem::web::Data<&Arc<crate::State>>,
        vm: Path<String>,
        /// The file's path. One that starts with a slash is absolute and any other is relative to
        /// /home/jail: `cart.csv`, `/artifacts/checkout.mp4`.
        path: Query<String>,
        body: Binary<poem::Body>,
    ) -> Result<Received, Refused> {
        let subject = match state.authenticate(request).await {
            Ok(s) => s,
            Err(r) => return Ok(Received::Unauthorized(Json(r))),
        };
        let controller = controller(&state)?;
        async {
            match controller
                .copy_in(&subject, &vm, &path, body.0, request)
                .await
            {
                Err(error) => {
                    failed(&error);
                    if error.status() == StatusCode::BAD_REQUEST {
                        return Ok(Received::Invalid(Json(Box::new(error.into()))));
                    }
                    Err(error.into())
                }
                Ok(()) => Ok(Received::Written),
            }
        }
        .instrument(copy_span())
        .await
    }
}
