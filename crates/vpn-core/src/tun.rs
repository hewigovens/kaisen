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

    /// Write a single raw IPv4/IPv6 packet to the TUN interface, optionally reusing `scratch`.
    fn write_packet_with_scratch<'a>(
        &'a self,
        ip_packet: &'a [u8],
        scratch: &'a mut Vec<u8>,
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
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

/// Prepend the 4-byte BSD `utun` header matching the IP version nibble (`4` or `6`).
pub fn prepend_utun_header(ip_packet: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    let version = ip_packet.first().map(|b| b >> 4).unwrap_or(0);
    let header = match version {
        4 => UTUN_HEADER_IPV4,
        6 => UTUN_HEADER_IPV6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported IP packet version: {version}"),
            ))
        }
    };
    out.clear();
    out.reserve(4 + ip_packet.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(ip_packet);
    Ok(())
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
                    let slice = &scratch[..n];
                    if USES_UTUN_HEADER {
                        if let Some(ip_pkt) = strip_utun_header(slice) {
                            return Ok(ip_pkt.to_vec());
                        }
                        // Ignore malformed/tiny frames and keep reading.
                        continue;
                    } else {
                        return Ok(slice.to_vec());
                    }
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write a single raw IPv4/IPv6 packet to the TUN fd (prepending the 4-byte `utun` header on iOS/macOS),
    /// reusing `scratch` to avoid per-packet heap allocations.
    pub async fn write_packet_with_scratch(
        &self,
        ip_packet: &[u8],
        scratch: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let data: &[u8] = if USES_UTUN_HEADER {
            prepend_utun_header(ip_packet, scratch)?;
            scratch.as_slice()
        } else {
            ip_packet
        };

        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        data.as_ptr() as *const libc::c_void,
                        data.len(),
                    )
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

    /// Write a single raw IPv4/IPv6 packet to the TUN fd.
    pub async fn write_packet(&self, ip_packet: &[u8]) -> io::Result<usize> {
        let mut scratch = Vec::new();
        self.write_packet_with_scratch(ip_packet, &mut scratch)
            .await
    }
}

#[cfg(unix)]
impl PacketDevice for AsyncTun {
    async fn read_packet(&self, scratch: &mut [u8]) -> io::Result<Vec<u8>> {
        AsyncTun::read_packet(self, scratch).await
    }

    async fn write_packet_with_scratch(
        &self,
        ip_packet: &[u8],
        scratch: &mut Vec<u8>,
    ) -> io::Result<usize> {
        AsyncTun::write_packet_with_scratch(self, ip_packet, scratch).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_utun_header_framing_v4_and_v6() {
        let v4_pkt = [0x45, 0x00, 0x00, 0x14];
        let mut framed = Vec::new();
        prepend_utun_header(&v4_pkt, &mut framed).unwrap();
        assert_eq!(&framed[..4], &UTUN_HEADER_IPV4);
        assert_eq!(strip_utun_header(&framed), Some(&v4_pkt[..]));

        let v6_pkt = [0x60, 0x00, 0x00, 0x00];
        prepend_utun_header(&v6_pkt, &mut framed).unwrap();
        assert_eq!(&framed[..4], &UTUN_HEADER_IPV6);
        assert_eq!(strip_utun_header(&framed), Some(&v6_pkt[..]));
    }
}
