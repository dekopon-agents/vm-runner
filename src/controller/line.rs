use super::proxy::Error;
use crate::caller::Caller;
use std::{future::Future, sync::Arc};
use tokio::sync::{AcquireError, Mutex, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

pub(super) const WAITING: usize = 8;
// Each request in flight holds a blocking worker that needs others for file reads and lookups, so
// both bounds together stay under half of the runtime's 1024.
const WORK: u32 = 256;
// One VM's 64 jobs can all be cancelled at once and still leave room for another VM's close.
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
    pub(crate) fn admission(&self, method: &poem::http::Method) -> Arc<Semaphore> {
        Arc::clone(if method == poem::http::Method::DELETE {
            &self.stops
        } else {
            &self.work
        })
    }
    pub(crate) async fn drain(&self) -> Result<(), AcquireError> {
        let _worked = self.work.acquire_many(WORK).await?;
        let _stopped = self.stops.acquire_many(STOPS).await?;
        Ok(())
    }
}

struct Lane {
    places: Arc<Semaphore>,
    turn: Arc<Semaphore>,
}
impl Lane {
    fn new(waiting: usize) -> Self {
        Self {
            places: Arc::new(Semaphore::new(1 + waiting)),
            turn: Arc::new(Semaphore::new(1)),
        }
    }
    async fn enter(&self, caller: &Caller) -> Result<Turn, Error> {
        let place = Arc::clone(&self.places)
            .try_acquire_owned()
            .map_err(|_full| Error::Busy)?;
        let turn = unless_hung_up(caller, Arc::clone(&self.turn).acquire_owned())
            .await?
            .map_err(|_closed| Error::NotFound)?;
        Ok(Turn {
            _turn: turn,
            _place: place,
        })
    }
}
async fn unless_hung_up<T>(caller: &Caller, ready: impl Future<Output = T>) -> Result<T, Error> {
    tokio::select! {
        biased;
        () = caller.disconnected() => Err(Error::HungUp),
        value = ready => Ok(value),
    }
}
pub(super) struct Turn {
    _turn: OwnedSemaphorePermit,
    _place: OwnedSemaphorePermit,
}
pub(super) type Starting = OwnedMutexGuard<()>;

// A VM's registry entry owns its line, so the line goes when the VM does.
pub(super) struct Line {
    commands: Lane,
    reads: Lane,
    waits: Lane,
    pub(super) downloads: Arc<Semaphore>,
    // Held by the request that runs a start, which can outlive that request's turn. A close waits for
    // it, so of a start's awaits only the pod create may run on after the session retires.
    start: Arc<Mutex<()>>,
    // When the pod last heard the VM was used. Held across the write, so the times land in order.
    pub(super) recorded: Mutex<u64>,
    retired: CancellationToken,
}
impl Line {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            commands: Lane::new(WAITING),
            reads: Lane::new(WAITING),
            waits: Lane::new(0),
            downloads: Arc::new(Semaphore::new(1)),
            start: Arc::new(Mutex::new(())),
            recorded: Mutex::new(0),
            retired: CancellationToken::new(),
        })
    }
    pub(super) async fn command(&self, caller: &Caller) -> Result<(Turn, Starting), Error> {
        let turn = self.commands.enter(caller).await?;
        let starting = unless_hung_up(caller, Arc::clone(&self.start).lock_owned()).await?;
        Ok((turn, starting))
    }
    pub(super) async fn read(&self, caller: &Caller) -> Result<Turn, Error> {
        self.reads.enter(caller).await
    }
    pub(super) async fn wait(&self, caller: &Caller) -> Result<Turn, Error> {
        self.waits.enter(caller).await
    }
    pub(super) fn is_starting(&self) -> bool {
        self.start.try_lock().is_err()
    }
    pub(super) async fn start_settled(&self) {
        drop(self.start.lock().await);
    }
    #[cfg(test)]
    pub(super) fn is_free(&self) -> bool {
        self.commands.turn.available_permits() == 1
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
