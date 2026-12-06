use std::future::Future;
use std::io;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;

/// BSD `utun` 4-byte address family headers (big-endian `u32`).
#[cfg(unix)]
pub const UTUN_HEADER_IPV4: [u8; 4] = (libc::AF_INET as u32).to_be_bytes();
#[cfg(unix)]
pub const UTUN_HEADER_IPV6: [u8; 4] = (libc::AF_INET6 as u32).to_be_bytes();

#[cfg(not(unix))]
pub const UTUN_HEADER_IPV4: [u8; 4] = 2u32.to_be_bytes();
#[cfg(not(unix))]
pub const UTUN_HEADER_IPV6: [u8; 4] = 30u32.to_be_bytes();

/// Platform-agnostic async L3 packet device (`AsyncTun` on Unix, Wintun on Windows).
pub trait PacketDevice: Send + Sync + 'static {
    /// Read a single raw IPv4/IPv6 packet from the TUN interface.
    /// Implementations **must** be cancel-safe for `tokio::select!`.
    fn read_packet<'a>(
        &'a self,
        scratch: &'a mut [u8],
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send + 'a;

    /// Write a single raw IPv4/IPv6 packet to the TUN interface.
    fn write_packet<'a>(
        &'a self,
        ip_packet: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;

    /// Non-blocking read of the next available IP packet for batch draining.
    /// Returns `Ok(None)` when no packet is immediately ready.
    fn try_read_packet(&self, _scratch: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

/// Whether the current target OS uses a 4-byte BSD `utun` protocol header.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub const USES_UTUN_HEADER: bool = true;

#[cfg(not(any(target_os = "ios", target_os = "macos")))]
pub const USES_UTUN_HEADER: bool = false;

/// Strip the 4-byte BSD `utun` header from `raw` and return the inner IP packet slice.
pub fn strip_utun_header(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() <= 4 {
        return None;
    }
    Some(&raw[4..])
}

/// Return the 4-byte BSD `utun` header matching the IP version nibble (`4` or `6`).
pub fn utun_header(ip_packet: &[u8]) -> io::Result<[u8; 4]> {
    match ip_packet.first().map(|b| b >> 4).unwrap_or(0) {
        4 => Ok(UTUN_HEADER_IPV4),
        6 => Ok(UTUN_HEADER_IPV6),
        v => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported IP packet version: {v}"),
        )),
    }
}

#[cfg(unix)]
fn parse_tun_frame(raw: &[u8]) -> Option<Vec<u8>> {
    if USES_UTUN_HEADER {
        strip_utun_header(raw).map(|p| p.to_vec())
    } else {
        Some(raw.to_vec())
    }
}

/// Non-blocking async wrapper around an OS TUN file descriptor (`utun` on iOS/macOS, `tun` on Android/Linux).
///
/// Note: On iOS, `NEPacketTunnelProvider` owns the `utun` fd, so we `dup()` the incoming fd
/// before taking ownership with `OwnedFd`. That way closing `AsyncTun` never closes iOS's
/// underlying `packetFlow` fd out from under NetworkExtension.
#[cfg(unix)]
pub struct AsyncTun {
    inner: AsyncFd<OwnedFd>,
}

#[cfg(unix)]
impl AsyncTun {
    /// Duplicate `raw_fd`, set `O_NONBLOCK`, and wrap in `tokio::io::unix::AsyncFd`.
    pub fn from_raw_fd_dup(raw_fd: RawFd) -> io::Result<Self> {
        if raw_fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TUN fd: {raw_fd}"),
            ));
        }

        // Duplicate so Rust owns its descriptor lifecycle cleanly.
        let dup_fd = unsafe { libc::dup(raw_fd) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };

        let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `owned` is an exclusively owned, non-blocking `OwnedFd` created via `dup()`.
        let inner = unsafe { AsyncFd::register(owned) }?;
        Ok(Self { inner })
    }

    /// Read a single raw IPv4/IPv6 packet from the TUN fd (stripping the 4-byte `utun` header on iOS/macOS).
    pub async fn read_packet(&self, scratch: &mut [u8]) -> io::Result<Vec<u8>> {
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        scratch.as_mut_ptr() as *mut libc::c_void,
                        scratch.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => {
                    if let Some(ip_pkt) = parse_tun_frame(&scratch[..n]) {
                        return Ok(ip_pkt);
                    }
                    // Ignore malformed/tiny frames and keep reading.
                    continue;
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write a single raw IPv4/IPv6 packet to the TUN fd. On iOS/macOS (`utun`), uses `writev`
    /// to prepend the 4-byte address family header without copying the IP payload.
    pub async fn write_packet(&self, ip_packet: &[u8]) -> io::Result<usize> {
        let header = if USES_UTUN_HEADER {
            Some(utun_header(ip_packet)?)
        } else {
            None
        };

        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| {
                let n = if let Some(ref hdr) = header {
                    let iovs = [
                        libc::iovec {
                            iov_base: hdr.as_ptr() as *mut libc::c_void,
                            iov_len: hdr.len(),
                        },
                        libc::iovec {
                            iov_base: ip_packet.as_ptr() as *mut libc::c_void,
                            iov_len: ip_packet.len(),
                        },
                    ];
                    unsafe { libc::writev(inner.as_raw_fd(), iovs.as_ptr(), 2) }
                } else {
                    unsafe {
                        libc::write(
                            inner.as_raw_fd(),
                            ip_packet.as_ptr() as *const libc::c_void,
                            ip_packet.len(),
                        )
                    }
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(result) => return result,
                Err(_would_block) => continue,
            }
        }
    }

    /// Non-blocking single-packet read for batch draining after `read_packet` wakes.
    pub fn try_read_packet(&self, scratch: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
        loop {
            let n = unsafe {
                libc::read(
                    self.inner.as_raw_fd(),
                    scratch.as_mut_ptr() as *mut libc::c_void,
                    scratch.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Ok(None);
                }
                return Err(err);
            }
            if let Some(ip_pkt) = parse_tun_frame(&scratch[..n as usize]) {
                return Ok(Some(ip_pkt));
            }
        }
    }
}

#[cfg(unix)]
impl PacketDevice for AsyncTun {
    async fn read_packet(&self, scratch: &mut [u8]) -> io::Result<Vec<u8>> {
        AsyncTun::read_packet(self, scratch).await
    }

    async fn write_packet(&self, ip_packet: &[u8]) -> io::Result<usize> {
        AsyncTun::write_packet(self, ip_packet).await
    }

    fn try_read_packet(&self, scratch: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
        AsyncTun::try_read_packet(self, scratch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_utun_header_framing_v4_and_v6() {
        let v4_pkt = [0x45, 0x00, 0x00, 0x14];
        assert_eq!(utun_header(&v4_pkt).unwrap(), UTUN_HEADER_IPV4);
        let mut framed = UTUN_HEADER_IPV4.to_vec();
        framed.extend_from_slice(&v4_pkt);
        assert_eq!(strip_utun_header(&framed), Some(&v4_pkt[..]));

        let v6_pkt = [0x60, 0x00, 0x00, 0x00];
        assert_eq!(utun_header(&v6_pkt).unwrap(), UTUN_HEADER_IPV6);
        let mut framed6 = UTUN_HEADER_IPV6.to_vec();
        framed6.extend_from_slice(&v6_pkt);
        assert_eq!(strip_utun_header(&framed6), Some(&v6_pkt[..]));
    }
}
