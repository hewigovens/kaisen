use super::framing::{encode_varint, H3_FRAME_DATA};
use bytes::{Buf, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Max payload bytes per single H3 DATA frame written by `poll_write`.
const MAX_H3_DATA_CHUNK: usize = 64 * 1024;

struct VarintReader {
    buf: [u8; 8],
    pos: usize,
    need: usize,
}

impl VarintReader {
    fn new() -> Self {
        Self {
            buf: [0u8; 8],
            pos: 0,
            need: 1,
        }
    }

    fn poll_read(
        &mut self,
        recv: &mut quinn::RecvStream,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<Option<u64>>> {
        loop {
            let mut rb = ReadBuf::new(&mut self.buf[self.pos..self.need]);
            ready!(Pin::new(&mut *recv).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                if self.pos == 0 {
                    return Poll::Ready(Ok(None));
                }
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated H3 varint",
                )));
            }
            self.pos += n;
            if self.pos == 1 && self.need == 1 {
                self.need = 1usize << (self.buf[0] >> 6);
            }
            if self.pos == self.need {
                let mut val = (self.buf[0] & 0x3f) as u64;
                for &b in &self.buf[1..self.need] {
                    val = (val << 8) | (b as u64);
                }
                self.pos = 0;
                self.need = 1;
                return Poll::Ready(Ok(Some(val)));
            }
        }
    }
}

enum ReadState {
    FrameType,
    FrameLen { frame_type: u64 },
    Data { remaining: u64 },
    Skip { remaining: u64 },
    Eof,
}

/// Zero-task `AsyncRead + AsyncWrite` wrapper over a QUIC bidirectional stream
/// carrying HTTP/3 `CONNECT` `DATA` frames.
pub(super) struct H3TunnelStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    read_state: ReadState,
    varint: VarintReader,
    write_buf: BytesMut,
    pending_written: Option<usize>,
}

impl H3TunnelStream {
    pub(super) fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            read_state: ReadState::FrameType,
            varint: VarintReader::new(),
            write_buf: BytesMut::with_capacity(16 * 1024 + 16),
            pending_written: None,
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut self.send).poll_write(cx, &self.write_buf))
                .map_err(io::Error::from)?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "QUIC send stream returned 0 bytes",
                )));
            }
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for H3TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.read_state {
                ReadState::Eof => return Poll::Ready(Ok(())),
                ReadState::FrameType => {
                    let Some(frame_type) = ready!(this.varint.poll_read(&mut this.recv, cx))?
                    else {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Ok(()));
                    };
                    this.read_state = ReadState::FrameLen { frame_type };
                }
                ReadState::FrameLen { frame_type } => {
                    let Some(frame_len) = ready!(this.varint.poll_read(&mut this.recv, cx))? else {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated H3 frame length",
                        )));
                    };
                    this.read_state = if frame_len == 0 {
                        ReadState::FrameType
                    } else if frame_type == H3_FRAME_DATA {
                        ReadState::Data {
                            remaining: frame_len,
                        }
                    } else {
                        ReadState::Skip {
                            remaining: frame_len,
                        }
                    };
                }
                ReadState::Data { ref mut remaining } => {
                    let cap = (*remaining).min(buf.remaining() as u64) as usize;
                    let mut limited = buf.take(cap);
                    ready!(Pin::new(&mut this.recv).poll_read(cx, &mut limited))?;
                    let n = limited.filled().len();
                    if n == 0 {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated H3 frame",
                        )));
                    }
                    // SAFETY: `limited` filled `n` bytes at the start of `buf`'s unfilled slice.
                    unsafe { buf.assume_init(n) };
                    buf.advance(n);
                    *remaining -= n as u64;
                    if *remaining == 0 {
                        this.read_state = ReadState::FrameType;
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadState::Skip { ref mut remaining } => {
                    let mut skip_buf = [0u8; 256];
                    let to_skip = (*remaining).min(skip_buf.len() as u64) as usize;
                    let mut rb = ReadBuf::new(&mut skip_buf[..to_skip]);
                    ready!(Pin::new(&mut this.recv).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        this.read_state = ReadState::Eof;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated H3 frame",
                        )));
                    }
                    *remaining -= n as u64;
                    if *remaining == 0 {
                        this.read_state = ReadState::FrameType;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for H3TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() && this.pending_written.is_none() {
            return Poll::Ready(Ok(0));
        }

        if this.pending_written.is_none() {
            let chunk_len = buf.len().min(MAX_H3_DATA_CHUNK);
            this.write_buf.reserve(10 + chunk_len);
            encode_varint(&mut this.write_buf, H3_FRAME_DATA);
            encode_varint(&mut this.write_buf, chunk_len as u64);
            this.write_buf.extend_from_slice(&buf[..chunk_len]);
            this.pending_written = Some(chunk_len);
        }

        // Do not report `Ready(n)` until the entire framed chunk has been handed to QUIC,
        // so callers that do not explicitly `flush()` never leave a tail stranded in `write_buf`.
        ready!(this.poll_drain_write_buf(cx))?;
        Poll::Ready(Ok(this.pending_written.take().unwrap_or(0)))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write_buf(cx))?;
        Pin::new(&mut this.send).poll_shutdown(cx)
    }
}
