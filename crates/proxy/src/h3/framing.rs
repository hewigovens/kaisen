use bytes::BufMut;
use std::io;

pub(super) const H3_STREAM_CONTROL: u64 = 0x00;
pub(crate) const H3_FRAME_DATA: u64 = 0x00;
pub(crate) const H3_FRAME_HEADERS: u64 = 0x01;
pub(super) const H3_FRAME_SETTINGS: u64 = 0x04;
pub(super) const H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;

pub(crate) const QPACK_STATIC_PREFIX: [u8; 2] = [0x00, 0x00];
pub(crate) const QPACK_INDEXED_STATIC: u8 = 0xc0;
const QPACK_LITERAL_STATIC_NAME: u8 = 0x50;
const QPACK_LITERAL_FIELD: u8 = 0x20;
const QPACK_PLAIN_STRING: u8 = 0x00;

const QPACK_STATIC_AUTHORITY: usize = 0;
const QPACK_STATIC_METHOD_CONNECT: u8 = 15;
pub(crate) const QPACK_STATIC_STATUS_200: usize = 25;

const QPACK_FLAG_INDEXED: u8 = 0x80;
const QPACK_FLAG_INDEXED_STATIC: u8 = 0x40;
const QPACK_FLAG_LITERAL_NAME_REF: u8 = 0x40;
const QPACK_FLAG_NAME_REF_STATIC: u8 = 0x10;
const QPACK_FLAG_LITERAL: u8 = 0x20;
const QPACK_FLAG_LITERAL_NAME_HUFFMAN: u8 = 0x08;
const QPACK_FLAG_HUFFMAN: u8 = 0x80;

const HUFFMAN_DIGIT_0_TO_2_MAX: u8 = 2;
const HUFFMAN_DIGIT_3_CODE: u8 = 0x19;
const HUFFMAN_DIGIT_9_CODE: u8 = 0x1f;

pub(super) fn encode_varint(out: &mut impl BufMut, v: u64) {
    if v < (1 << 6) {
        out.put_u8(v as u8);
    } else if v < (1 << 14) {
        out.put_u16((v as u16) | 0x4000);
    } else if v < (1 << 30) {
        out.put_u32((v as u32) | 0x8000_0000);
    } else {
        out.put_u64(v | 0xc000_0000_0000_0000);
    }
}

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

pub(super) fn encode_control_settings() -> Vec<u8> {
    let mut payload = Vec::with_capacity(4);
    encode_varint(&mut payload, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY);
    encode_varint(&mut payload, 0);

    let mut ctrl_buf = Vec::with_capacity(16);
    encode_varint(&mut ctrl_buf, H3_STREAM_CONTROL);
    encode_varint(&mut ctrl_buf, H3_FRAME_SETTINGS);
    encode_varint(&mut ctrl_buf, payload.len() as u64);
    ctrl_buf.extend_from_slice(&payload);
    ctrl_buf
}

pub(super) fn encode_connect_headers_frame(
    authority: &str,
    user_agent: &str,
    proxy_auth: Option<&[u8]>,
) -> Vec<u8> {
    // RFC 9114 §4.4: CONNECT must omit :scheme and :path (quic-go/http3 rejects them).
    let mut qpack = Vec::with_capacity(256);
    qpack.extend_from_slice(&QPACK_STATIC_PREFIX);
    qpack.push(QPACK_INDEXED_STATIC | QPACK_STATIC_METHOD_CONNECT);
    qpack_literal_static_name(&mut qpack, QPACK_STATIC_AUTHORITY, authority.as_bytes());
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
    qpack_encode_prefixed_int(out, 4, QPACK_LITERAL_STATIC_NAME, static_index);
    qpack_encode_prefixed_int(out, 7, QPACK_PLAIN_STRING, value.len());
    out.extend_from_slice(value);
}

fn qpack_literal_field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    qpack_encode_prefixed_int(out, 3, QPACK_LITERAL_FIELD, name.len());
    out.extend_from_slice(name);
    qpack_encode_prefixed_int(out, 7, QPACK_PLAIN_STRING, value.len());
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
        QPACK_STATIC_STATUS_200 => Some(200),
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
        if (b & QPACK_FLAG_INDEXED) != 0 {
            let is_static = (b & QPACK_FLAG_INDEXED_STATIC) != 0;
            let idx = qpack_decode_prefixed_int(payload, &mut pos, 6)?;
            if is_static {
                if let Some(code) = static_status_code(idx) {
                    return Ok(code);
                }
            }
        } else if (b & QPACK_FLAG_LITERAL_NAME_REF) != 0 {
            let is_static = (b & QPACK_FLAG_NAME_REF_STATIC) != 0;
            let idx = qpack_decode_prefixed_int(payload, &mut pos, 4)?;
            let huffman = payload
                .get(pos)
                .is_some_and(|&v| (v & QPACK_FLAG_HUFFMAN) != 0);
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
        } else if (b & QPACK_FLAG_LITERAL) != 0 {
            let name_huffman = (b & QPACK_FLAG_LITERAL_NAME_HUFFMAN) != 0;
            let nlen = qpack_decode_prefixed_int(payload, &mut pos, 3)?;
            if pos + nlen > payload.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated QPACK name",
                ));
            }
            let name = &payload[pos..pos + nlen];
            pos += nlen;
            let val_huffman = payload
                .get(pos)
                .is_some_and(|&v| (v & QPACK_FLAG_HUFFMAN) != 0);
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
    let mut digits = String::with_capacity(3);
    let mut bit_buf: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in val {
        bit_buf = (bit_buf << 8) | (byte as u32);
        bits += 8;
        while bits >= 5 {
            let top5 = ((bit_buf >> (bits - 5)) & 0x1f) as u8;
            if top5 <= HUFFMAN_DIGIT_0_TO_2_MAX {
                digits.push((b'0' + top5) as char);
                bits -= 5;
            } else if bits >= 6 {
                let top6 = ((bit_buf >> (bits - 6)) & 0x3f) as u8;
                if (HUFFMAN_DIGIT_3_CODE..=HUFFMAN_DIGIT_9_CODE).contains(&top6) {
                    digits.push((b'3' + (top6 - HUFFMAN_DIGIT_3_CODE)) as char);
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
        assert_eq!(
            parse_qpack_status(&[
                QPACK_STATIC_PREFIX[0],
                QPACK_STATIC_PREFIX[1],
                QPACK_INDEXED_STATIC | QPACK_STATIC_STATUS_200 as u8,
            ])
            .unwrap(),
            200
        );
        let mut raw407 = QPACK_STATIC_PREFIX.to_vec();
        qpack_literal_static_name(&mut raw407, QPACK_STATIC_STATUS_200, b"407");
        assert_eq!(parse_qpack_status(&raw407).unwrap(), 407);
        let mut huff = vec![0x00, 0x00, 0x5f, 10, 0x83, 0x68, 0x0e, 0xff];
        assert_eq!(parse_qpack_status(&huff).unwrap(), 407);
        huff.clear();
        huff.extend_from_slice(&[0x00, 0x00, 0x5f, 10, 0x82, 0x10, 0x01]);
        assert_eq!(parse_qpack_status(&huff).unwrap(), 200);
    }
}
