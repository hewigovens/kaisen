use std::io;

// HTTP/3 stream & frame constants (RFC 9114).
pub(super) const H3_STREAM_CONTROL: u64 = 0x00;
pub(super) const H3_FRAME_DATA: u64 = 0x00;
pub(super) const H3_FRAME_HEADERS: u64 = 0x01;
pub(super) const H3_FRAME_SETTINGS: u64 = 0x04;
pub(super) const H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;

/// Encode a QUIC variable-length integer (RFC 9000 §16).
pub(super) fn encode_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Read a QUIC variable-length integer from a receive stream; returns `Ok(None)` on clean EOF.
pub(super) async fn read_varint(recv: &mut quinn::RecvStream) -> io::Result<Option<u64>> {
    let mut first = [0u8; 1];
    match recv.read_exact(&mut first).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(io::Error::other(format!("QUIC varint read error: {e}"))),
    }
    let tag = first[0] >> 6;
    let mut val = (first[0] & 0x3f) as u64;
    let extra = (1usize << tag) - 1;
    if extra > 0 {
        let mut rest = [0u8; 7];
        recv.read_exact(&mut rest[..extra])
            .await
            .map_err(|e| io::Error::other(format!("QUIC varint tail read error: {e}")))?;
        for &b in &rest[..extra] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(Some(val))
}

/// Read an HTTP/3 frame header `(frame_type, frame_len)`; returns `Ok(None)` on clean EOF.
pub(super) async fn read_frame_header(
    recv: &mut quinn::RecvStream,
) -> io::Result<Option<(u64, u64)>> {
    let Some(frame_type) = read_varint(recv).await? else {
        return Ok(None);
    };
    let frame_len = read_varint(recv)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated H3 frame length"))?;
    Ok(Some((frame_type, frame_len)))
}

/// Encode the client Control Stream preface + `SETTINGS` (`QPACK_MAX_TABLE_CAPACITY = 0`).
pub(super) fn encode_control_settings() -> Vec<u8> {
    let mut ctrl_buf = Vec::with_capacity(16);
    encode_varint(&mut ctrl_buf, H3_STREAM_CONTROL);
    encode_varint(&mut ctrl_buf, H3_FRAME_SETTINGS);
    // Payload: (QPACK_MAX_TABLE_CAPACITY = 0x01, value = 0x00) => 2 bytes.
    encode_varint(&mut ctrl_buf, 2);
    encode_varint(&mut ctrl_buf, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    encode_varint(&mut ctrl_buf, 0);
    ctrl_buf
}

/// Encode an RFC 9114 §4.4 `CONNECT` `HEADERS` frame (static-only QPACK, omitting `:scheme` and `:path`).
pub(super) fn encode_connect_headers_frame(
    authority: &str,
    user_agent: &str,
    proxy_auth: Option<&[u8]>,
) -> Vec<u8> {
    let mut qpack = Vec::with_capacity(256);
    // RFC 9204 §4.5.1: Required Insert Count = 0, Delta Base = 0.
    qpack.push(0x00);
    qpack.push(0x00);

    // RFC 9204 Appendix A index 15: :method = CONNECT (indexed static: 1100_0000 | 15 = 0xcf).
    qpack.push(0xcf);
    // Index 0: :authority = <authority> (literal with static name ref: 0101_0000 | 0 = 0x50).
    qpack_literal_static_name(&mut qpack, 0, authority.as_bytes());
    qpack_literal_field(&mut qpack, b"host", authority.as_bytes());
    qpack_literal_field(&mut qpack, b"user-agent", user_agent.as_bytes());
    qpack_literal_field(&mut qpack, b"content-type", b"application/octet-stream");
    if let Some(auth) = proxy_auth {
        qpack_literal_field(&mut qpack, b"proxy-authorization", auth);
    }

    let mut frame = Vec::with_capacity(qpack.len() + 8);
    encode_varint(&mut frame, H3_FRAME_HEADERS);
    encode_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

/// Read HTTP/3 response frames until `HEADERS` and parse its `:status` code.
pub(super) async fn read_connect_response_status(recv: &mut quinn::RecvStream) -> io::Result<u16> {
    loop {
        let Some((frame_type, frame_len)) = read_frame_header(recv).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "H3 stream closed before response HEADERS",
            ));
        };
        if frame_len > 64 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("H3 response frame too large ({frame_len} bytes)"),
            ));
        }
        let mut payload = vec![0u8; frame_len as usize];
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| io::Error::other(format!("H3 response read error: {e}")))?;
        if frame_type == H3_FRAME_HEADERS {
            return parse_qpack_status(&payload);
        }
    }
}

fn qpack_encode_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(mask | (val as u8));
    } else {
        out.push(mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

pub(super) fn qpack_literal_static_name(out: &mut Vec<u8>, static_index: usize, value: &[u8]) {
    // 0101_xxxx (N=0, T=1, 4-bit prefix)
    qpack_encode_prefixed_int(out, 4, 0x50, static_index);
    // H=0, 7-bit prefix length
    qpack_encode_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

fn qpack_literal_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    // 0010_0xxx (N=0, H=0, 3-bit prefix)
    qpack_encode_prefixed_int(out, 3, 0x20, name.len());
    out.extend_from_slice(name);
    // H=0, 7-bit prefix length
    qpack_encode_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

fn qpack_decode_prefixed_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> io::Result<usize> {
    if *pos >= buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated QPACK integer",
        ));
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let first = (buf[*pos] as usize) & max_prefix;
    *pos += 1;
    if first < max_prefix {
        return Ok(first);
    }
    let mut val = max_prefix;
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated QPACK integer continuation",
            ));
        }
        let b = buf[*pos];
        *pos += 1;
        val = val
            .checked_add(((b & 0x7f) as usize) << shift)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "QPACK integer overflow"))?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift > 28 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "QPACK integer too large",
            ));
        }
    }
}

fn static_status_code(index: usize) -> Option<u16> {
    match index {
        24 => Some(103),
        25 => Some(200),
        26 => Some(304),
        27 => Some(404),
        28 => Some(503),
        63 => Some(100),
        64 => Some(204),
        65 => Some(206),
        66 => Some(302),
        67 => Some(400),
        68 => Some(403),
        69 => Some(421),
        70 => Some(425),
        71 => Some(500),
        _ => None,
    }
}

/// Parse the HTTP `:status` code from a static-only QPACK `HEADERS` payload.
pub(super) fn parse_qpack_status(payload: &[u8]) -> io::Result<u16> {
    let mut pos = 0usize;
    let ric = qpack_decode_prefixed_int(payload, &mut pos, 8)?;
    let _delta_base = qpack_decode_prefixed_int(payload, &mut pos, 7)?;
    if ric != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected QPACK dynamic table reference (RIC={ric})"),
        ));
    }

    while pos < payload.len() {
        let b = payload[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T idx(6)
            let is_static = (b & 0x40) != 0;
            let idx = qpack_decode_prefixed_int(payload, &mut pos, 6)?;
            if is_static {
                if let Some(code) = static_status_code(idx) {
                    return Ok(code);
                }
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 01 N T idx(4)
            let is_static = (b & 0x10) != 0;
            let idx = qpack_decode_prefixed_int(payload, &mut pos, 4)?;
            let huffman = payload.get(pos).is_some_and(|&v| (v & 0x80) != 0);
            let vlen = qpack_decode_prefixed_int(payload, &mut pos, 7)?;
            if pos + vlen > payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated QPACK value",
                ));
            }
            let val = &payload[pos..pos + vlen];
            pos += vlen;
            if is_static && static_status_code(idx).is_some() {
                return parse_status_bytes(val, huffman);
            }
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 001 N H nlen(3)
            let name_huffman = (b & 0x08) != 0;
            let nlen = qpack_decode_prefixed_int(payload, &mut pos, 3)?;
            if pos + nlen > payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated QPACK name",
                ));
            }
            let name = &payload[pos..pos + nlen];
            pos += nlen;
            let val_huffman = payload.get(pos).is_some_and(|&v| (v & 0x80) != 0);
            let vlen = qpack_decode_prefixed_int(payload, &mut pos, 7)?;
            if pos + vlen > payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated QPACK value",
                ));
            }
            let val = &payload[pos..pos + vlen];
            pos += vlen;
            if !name_huffman && name == b":status" {
                return parse_status_bytes(val, val_huffman);
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected post-base QPACK field",
            ));
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "H3 response missing :status header",
    ))
}

fn parse_status_bytes(val: &[u8], huffman: bool) -> io::Result<u16> {
    if !huffman {
        let s = std::str::from_utf8(val)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 :status"))?;
        return s.parse::<u16>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid :status '{s}'"))
        });
    }
    // Decode RFC 7541 Huffman digits ('0'..'9' are 5-bit or 6-bit codes).
    let mut digits = String::with_capacity(3);
    let mut bit_buf: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in val {
        bit_buf = (bit_buf << 8) | (byte as u32);
        bits += 8;
        while bits >= 5 {
            let top5 = ((bit_buf >> (bits - 5)) & 0x1f) as u8;
            if top5 <= 2 {
                // '0' = 00000 (0), '1' = 00001 (1), '2' = 00010 (2)
                digits.push((b'0' + top5) as char);
                bits -= 5;
            } else if bits >= 6 {
                let top6 = ((bit_buf >> (bits - 6)) & 0x3f) as u8;
                if (0x19..=0x1f).contains(&top6) {
                    // '3' = 011001 (0x19) .. '9' = 011111 (0x1f)
                    digits.push((b'3' + (top6 - 0x19)) as char);
                    bits -= 6;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }
    digits.parse::<u16>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported Huffman :status ({val:02x?})"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qpack_status_parsing_huffman_and_raw() {
        // Static index 25 -> 200
        assert_eq!(parse_qpack_status(&[0x00, 0x00, 0xd9]).unwrap(), 200);
        // Literal static name ref (index 25) + raw "407"
        let mut raw407 = vec![0x00, 0x00];
        qpack_literal_static_name(&mut raw407, 25, b"407");
        assert_eq!(parse_qpack_status(&raw407).unwrap(), 407);
        // Literal static name ref (index 25) + Huffman "407"
        let mut huff = vec![0x00, 0x00, 0x5f, 10, 0x83, 0x68, 0x0e, 0xff];
        assert_eq!(parse_qpack_status(&huff).unwrap(), 407);
        // Huffman "200"
        huff.clear();
        huff.extend_from_slice(&[0x00, 0x00, 0x5f, 10, 0x82, 0x10, 0x01]);
        assert_eq!(parse_qpack_status(&huff).unwrap(), 200);
    }
}
