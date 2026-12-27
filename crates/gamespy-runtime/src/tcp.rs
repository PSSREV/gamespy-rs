//! Caller-owned asynchronous TCP connections and admission.
//!
//! Connections and listeners are service-independent.
//! They have no default domain or port; see the [crate endpoint table](crate)
//! for the protocols layered on this transport.
use std::{
    future::poll_fn,
    io,
    net::{SocketAddr, TcpListener, TcpStream},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// An owned connection with inherent async I/O; no I/O trait imports are needed.
/// Its owner controls its lifetime independently of the accepting listener.
/// Wraps an existing socket; it does not retain the client's resolved DNS name
/// or offer hostname resolution. Address accessors return numeric socket addresses.
pub struct Connection {
    stream: tokio::net::TcpStream,
    read_timeout: Option<Duration>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("stream", &self.stream)
            .field("read_timeout", &self.read_timeout)
            .finish_non_exhaustive()
    }
}

/// Async listener on the caller's runtime.
/// Drop closes only the listening socket. Accepted connections belong to their
/// callers, who control concurrency, cancellation and cleanup.
pub struct ManagedListener {
    listener: tokio::net::TcpListener,
}

impl ManagedListener {
    /// Register an application-bound socket with the caller's Tokio I/O driver.
    ///
    /// # Panics
    /// Panics outside a Tokio runtime with I/O enabled, as `from_std` does.
    pub fn from_listener(listener: TcpListener) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener: tokio::net::TcpListener::from_std(listener)?,
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    /// Accept an owned connection without scheduling or throttling work.
    /// Cancelling this future leaves already returned connections unaffected.
    pub async fn accept(&self) -> io::Result<Connection> {
        let (stream, _) = self.listener.accept().await?;
        Ok(Connection {
            stream,
            read_timeout: None,
        })
    }
}

impl Connection {
    /// Import an accepted socket in the caller's Tokio I/O context, switching
    /// it to nonblocking mode.
    ///
    /// # Panics
    /// Panics outside a Tokio runtime with I/O enabled, as `from_std` does.
    pub fn from_stream(stream: TcpStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream: tokio::net::TcpStream::from_std(stream)?,
            read_timeout: None,
        })
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.stream.local_addr()
    }
    pub fn set_nodelay(&self, value: bool) -> io::Result<()> {
        self.stream.set_nodelay(value)
    }
    /// Set the deadline for each `read` (and each read within `read_exact`).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        if timeout == Some(Duration::ZERO) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.read_timeout = timeout;
        Ok(())
    }
    /// Poll socket readiness directly, without applying the `read` timeout.
    pub fn poll_read(&mut self, cx: &mut Context<'_>, bytes: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buffer = ReadBuf::new(bytes);
        Pin::new(&mut self.stream)
            .poll_read(cx, &mut buffer)
            .map_ok(|()| buffer.filled().len())
    }
    pub fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    pub fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    /// Cancellation-safe: dropping this future does not consume unread bytes.
    pub async fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let timeout = self.read_timeout;
        let read = poll_fn(|cx| self.poll_read(cx, bytes));
        match timeout {
            Some(timeout) => tokio::time::timeout(timeout, read)
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?,
            None => read.await,
        }
    }
    /// May consume a partial buffer if cancelled or an error is returned.
    pub async fn read_exact(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            match self.read(bytes).await {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => bytes = &mut bytes[n..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    pub async fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        poll_fn(|cx| self.poll_write(cx, bytes)).await
    }
    /// May send a partial buffer if cancelled or an error is returned.
    pub async fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            match self.write(bytes).await {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => bytes = &bytes[n..],
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    pub(crate) async fn write_all_within(&mut self, timeout: Duration, bytes: &[u8]) -> bool {
        matches!(
            tokio::time::timeout(timeout, self.write_all(bytes)).await,
            Ok(Ok(()))
        )
    }
    pub(crate) async fn write_all_until(
        &mut self,
        deadline: tokio::time::Instant,
        bytes: &[u8],
    ) -> bool {
        tokio::time::Instant::now() < deadline
            && matches!(
                tokio::time::timeout_at(deadline, self.write_all(bytes)).await,
                Ok(Ok(()))
            )
    }
    pub async fn flush(&mut self) -> io::Result<()> {
        poll_fn(|cx| self.poll_flush(cx)).await
    }
    /// Finish the write side explicitly. Reads may continue until the peer closes.
    ///
    /// # Cancellation safety
    ///
    /// Await this operation to finish write-side shutdown. Cancelling it does not
    /// guarantee completion. Use [`Self::close`] to also release the owned socket.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut self.stream).poll_shutdown(cx)).await
    }

    /// Finish write-side shutdown and consume the connection, releasing its socket.
    /// This does not wait for a protocol acknowledgement from the peer.
    ///
    /// # Cancellation safety
    ///
    /// Cancelling releases the socket through ordinary drop but does not guarantee
    /// write-side shutdown completed. Await the result when that distinction matters.
    pub async fn close(mut self) -> io::Result<()> {
        self.shutdown().await
    }
}

#[cfg(test)]
mod tests;
