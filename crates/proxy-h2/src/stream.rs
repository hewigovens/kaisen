use bytes::{Buf, Bytes};
use h2::{RecvStream, SendStream};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Bidirectional `AsyncRead + AsyncWrite` stream backed by an HTTP/2 `CONNECT` stream.
pub struct H2TunnelStream {
    recv: RecvStream,
    send: SendStream<Bytes>,
    read_buf: Bytes,
    read_eof: bool,
    write_closed: bool,
}

impl H2TunnelStream {
    pub fn new(recv: RecvStream, send: SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            read_buf: Bytes::new(),
            read_eof: false,
            write_closed: false,
        }
    }
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..n]);
            self.read_buf.advance(n);
            return Poll::Ready(Ok(()));
        }

        if self.read_eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::other(format!("h2 recv error: {err}"))));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    if len == 0 {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(len);
                    let n = len.min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    if n < len {
                        self.read_buf = chunk.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 send stream already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        self.send.reserve_capacity(buf.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 send stream closed",
            ))),
            Poll::Ready(Some(Err(err))) => {
                Poll::Ready(Err(io::Error::other(format!("h2 capacity error: {err}"))))
            }
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(buf.len());
                let data = Bytes::copy_from_slice(&buf[..n]);
                self.send
                    .send_data(data, false)
                    .map_err(|err| io::Error::other(format!("h2 send_data error: {err}")))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.write_closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}
