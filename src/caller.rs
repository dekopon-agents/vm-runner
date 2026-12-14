use poem::{
    http::uri::Scheme,
    listener::{Acceptor, Listener},
    web::{LocalAddr, RemoteAddr},
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

// The request future owns the sender, so a dropped request future is a client that hung up.
#[derive(Clone)]
pub(crate) struct Caller(watch::Receiver<()>);
impl Caller {
    pub(crate) fn connect() -> (watch::Sender<()>, Self) {
        let (connected, caller) = watch::channel(());
        (connected, Self(caller))
    }
    pub(crate) fn hung_up(&self) -> bool {
        self.0.has_changed().is_err()
    }
    pub(crate) async fn disconnected(&self) {
        let mut caller = self.0.clone();
        while caller.changed().await.is_ok() {}
    }
}

// Poem awaits an HTTP/1 connection again after hyper ends it for a client that hung up, which keeps
// the request future alive until its handler returns. Failing the flush ends that second await.
pub(crate) struct DropsHungUp<T>(pub(crate) T);
impl<L: Listener> Listener for DropsHungUp<L> {
    type Acceptor = DropsHungUp<L::Acceptor>;
    async fn into_acceptor(self) -> io::Result<Self::Acceptor> {
        Ok(DropsHungUp(self.0.into_acceptor().await?))
    }
}
impl<A: Acceptor> Acceptor for DropsHungUp<A> {
    type Io = Connection<A::Io>;
    fn local_addr(&self) -> Vec<LocalAddr> {
        self.0.local_addr()
    }
    async fn accept(&mut self) -> io::Result<(Self::Io, LocalAddr, RemoteAddr, Scheme)> {
        let (io, local, remote, scheme) = self.0.accept().await?;
        let connection = Connection { io, hung_up: false };
        Ok((connection, local, remote, scheme))
    }
}

pub(crate) struct Connection<T> {
    io: T,
    hung_up: bool,
}
impl<T: AsyncRead + Unpin> AsyncRead for Connection<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let free = buf.remaining();
        let result = ready!(Pin::new(&mut self.io).poll_read(cx, buf));
        self.hung_up |= result.is_err() || (free > 0 && buf.remaining() == free);
        Poll::Ready(result)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Connection<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.hung_up {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}
