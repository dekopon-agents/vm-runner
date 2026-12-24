use super::proxy::Error;
use crate::caller::Caller;
use std::{future::Future, sync::Arc};
use tokio::sync::{AcquireError, Mutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

pub(super) const WAITING: usize = 8;
// A copy keeps its place until its last byte, so these bound what one VM has under way.
pub(super) const COPIES: usize = 4;
// Each request in flight holds a blocking worker that needs others for file reads and lookups, so
// both bounds together stay under half of the runtime's 1024.
const WORK: u32 = 256;
// A close waits for its VM's pod to go, and must not wait behind commands.
const STOPS: u32 = 128;

pub(crate) struct Flights {
    work: Arc<Semaphore>,
    stops: Arc<Semaphore>,
}
impl Flights {
    pub(super) fn new() -> Self {
        Self {
            work: Arc::new(Semaphore::new(WORK as usize)),
            stops: Arc::new(Semaphore::new(STOPS as usize)),
        }
    }
    pub(crate) fn admission(&self, method: &poem::http::Method, path: &str) -> Arc<Semaphore> {
        use poem::http::Method;
        let ends_a_vm =
            method == Method::DELETE || (method == Method::POST && path.ends_with("/stop"));
        Arc::clone(if ends_a_vm { &self.stops } else { &self.work })
    }
    pub(crate) async fn drain(&self) -> Result<(), AcquireError> {
        let _worked = self.work.acquire_many(WORK).await?;
        let _stopped = self.stops.acquire_many(STOPS).await?;
        Ok(())
    }
}

async fn unless_hung_up<T>(caller: &Caller, ready: impl Future<Output = T>) -> Result<T, Error> {
    tokio::select! {
        biased;
        () = caller.disconnected() => Err(Error::HungUp),
        value = ready => Ok(value),
    }
}
fn place(places: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, Error> {
    Arc::clone(places)
        .try_acquire_owned()
        .map_err(|_full| Error::Busy)
}
pub(super) struct Turn {
    _turn: OwnedSemaphorePermit,
    _place: OwnedSemaphorePermit,
}
pub(super) type Starting = OwnedMutexGuard<()>;

// A VM's registry entry owns its line, so the line goes when the VM does.
pub(super) struct Line {
    commands: Arc<Semaphore>,
    turn: Arc<Semaphore>,
    copies: Arc<Semaphore>,
    // Held by the request that runs a start, which can outlive that request's turn. A close waits for
    // it, so of a start's awaits only the pod create may run on after the session retires.
    start: Arc<Mutex<()>>,
    retired: CancellationToken,
}
impl Line {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            commands: Arc::new(Semaphore::new(1 + WAITING)),
            turn: Arc::new(Semaphore::new(1)),
            copies: Arc::new(Semaphore::new(COPIES)),
            start: Arc::new(Mutex::new(())),
            retired: CancellationToken::new(),
        })
    }
    pub(super) async fn command(&self, caller: &Caller) -> Result<(Turn, Starting), Error> {
        let place = place(&self.commands)?;
        let turn = unless_hung_up(caller, Arc::clone(&self.turn).acquire_owned())
            .await?
            .map_err(|_closed| Error::Ended)?;
        let starting = unless_hung_up(caller, Arc::clone(&self.start).lock_owned()).await?;
        let turn = Turn {
            _turn: turn,
            _place: place,
        };
        Ok((turn, starting))
    }
    // Copies run beside a command and each other; only the VM's start is shared.
    pub(super) async fn copy(
        &self,
        caller: &Caller,
    ) -> Result<(OwnedSemaphorePermit, Starting), Error> {
        let place = place(&self.copies)?;
        let starting = unless_hung_up(caller, Arc::clone(&self.start).lock_owned()).await?;
        Ok((place, starting))
    }
    pub(super) fn is_starting(&self) -> bool {
        self.start.try_lock().is_err()
    }
    pub(super) async fn start_settled(&self) {
        drop(self.start.lock().await);
    }
    #[cfg(test)]
    pub(super) fn is_free(&self) -> bool {
        self.turn.available_permits() == 1
    }
    #[cfg(test)]
    pub(super) fn free_copies(&self) -> usize {
        self.copies.available_permits()
    }
    pub(super) fn retire(&self) {
        self.retired.cancel();
    }
    pub(super) async fn retired(&self) {
        self.retired.cancelled().await;
    }
    pub(super) async fn unless_retired<T>(
        &self,
        step: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        tokio::select! {
            biased;
            () = self.retired() => Err(Error::Boot("session retiring")),
            value = step => value,
        }
    }
}
