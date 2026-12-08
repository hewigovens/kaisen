use super::trust_anchors::{self, CHROME_TRUST_ANCHOR_IDS};
use super::TlsConnector;
use crate::test_support::self_signed_tls;
use rustls::RootCertStore;
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const SERVER_NAME: u16 = 0;
const SUPPORTED_GROUPS: u16 = 10;
const SIGNATURE_ALGORITHMS: u16 = 13;
const ALPN: u16 = 16;
const COMPRESS_CERTIFICATE: u16 = 27;
const SUPPORTED_VERSIONS: u16 = 43;
const KEY_SHARE: u16 = 51;
const APPLICATION_SETTINGS: u16 = 17613;
const TRUST_ANCHORS: u16 = 0xca34;
const X25519_MLKEM768: u16 = 0x11ec;
const X25519: u16 = 29;

struct ClientHello {
    ciphers: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl ClientHello {
    fn extension(&self, kind: u16) -> &[u8] {
        let (_, body) = self.extensions.iter().find(|(t, _)| *t == kind).unwrap();
        body
    }
}

/// RFC 8701 values, which BoringSSL draws at random per connection.
fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

fn u16s(bytes: &[u8]) -> Vec<u16> {
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect()
}

fn without_grease(values: Vec<u16>) -> Vec<u16> {
    values.into_iter().filter(|v| !is_grease(*v)).collect()
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (head, tail) = input.split_at(len);
    *input = tail;
    head
}

fn take_u16(input: &mut &[u8]) -> u16 {
    let bytes = take(input, 2);
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn parse_client_hello(mut body: &[u8]) -> ClientHello {
    take(&mut body, 2 + 32);
    let session_id_len = take(&mut body, 1)[0] as usize;
    take(&mut body, session_id_len);
    let ciphers_len = take_u16(&mut body) as usize;
    let ciphers = u16s(take(&mut body, ciphers_len));
    let compression_len = take(&mut body, 1)[0] as usize;
    take(&mut body, compression_len);
    let extensions_len = take_u16(&mut body) as usize;
    let mut rest = take(&mut body, extensions_len);

    let mut extensions = Vec::new();
    while !rest.is_empty() {
        let kind = take_u16(&mut rest);
        let len = take_u16(&mut rest) as usize;
        extensions.push((kind, take(&mut rest, len).to_vec()));
    }
    ClientHello {
        ciphers,
        extensions,
    }
}

/// The groups of each `KeyShareEntry` in a `key_share` extension body.
fn key_share_groups(mut body: &[u8]) -> Vec<u16> {
    take(&mut body, 2);
    let mut groups = Vec::new();
    while !body.is_empty() {
        groups.push(take_u16(&mut body));
        let len = take_u16(&mut body) as usize;
        take(&mut body, len);
    }
    groups
}

async fn read_client_hello(server: &mut DuplexStream) -> ClientHello {
    let mut record = [0u8; 5];
    server.read_exact(&mut record).await.unwrap();
    assert_eq!(record[0], 22, "expected a handshake record");
    let mut handshake = vec![0u8; u16::from_be_bytes([record[3], record[4]]) as usize];
    server.read_exact(&mut handshake).await.unwrap();
    assert_eq!(handshake[0], 1, "expected a ClientHello");
    parse_client_hello(&handshake[4..])
}

async fn capture_client_hello(sni: &'static str) -> ClientHello {
    let connector = TlsConnector::new(None).unwrap();
    let (client, mut server) = tokio::io::duplex(16 * 1024);
    let handshake = tokio::spawn(async move { connector.connect(sni, client).await });
    let hello = read_client_hello(&mut server).await;
    drop(server);
    assert!(handshake.await.unwrap().is_err());
    hello
}

/// Expected values are those of a ClientHello captured from Chrome 159.0.8154.59.
#[tokio::test]
async fn client_hello_matches_chrome() {
    let hello = capture_client_hello("example.com").await;

    assert!(is_grease(hello.ciphers[0]));
    assert_eq!(
        without_grease(hello.ciphers.clone()),
        [
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
            0x009c, 0x009d, 0x002f, 0x0035
        ]
    );

    let kinds: Vec<u16> = hello.extensions.iter().map(|(kind, _)| *kind).collect();
    assert!(is_grease(kinds[0]) && is_grease(*kinds.last().unwrap()));
    let mut kinds = without_grease(kinds);
    kinds.sort_unstable();
    assert_eq!(
        kinds,
        [0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 17613, 51764, 65037, 65281]
    );

    assert_eq!(
        without_grease(u16s(&hello.extension(SUPPORTED_GROUPS)[2..])),
        [X25519_MLKEM768, X25519, 23, 24]
    );
    assert_eq!(
        without_grease(key_share_groups(hello.extension(KEY_SHARE))),
        [X25519_MLKEM768, X25519]
    );
    assert_eq!(
        without_grease(u16s(&hello.extension(SIGNATURE_ALGORITHMS)[2..])),
        [0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    );
    assert_eq!(
        without_grease(u16s(&hello.extension(SUPPORTED_VERSIONS)[1..])),
        [0x0304, 0x0303]
    );
    assert_eq!(hello.extension(ALPN), b"\x00\x0c\x02h2\x08http/1.1");
    assert_eq!(hello.extension(APPLICATION_SETTINGS), b"\x00\x03\x02h2");
    assert_eq!(hello.extension(COMPRESS_CERTIFICATE), [2, 0, 2]);
    assert_eq!(
        &hello.extension(TRUST_ANCHORS)[2..],
        CHROME_TRUST_ANCHOR_IDS
    );
    assert_eq!(&hello.extension(SERVER_NAME)[5..], b"example.com");
}

#[tokio::test]
async fn ip_literal_is_not_sent_as_sni() {
    let hello = capture_client_hello("127.0.0.1").await;
    assert!(hello
        .extensions
        .iter()
        .all(|(kind, _)| *kind != SERVER_NAME));
}

#[test]
fn every_advertised_intermediate_is_bundled() {
    // 13 of the 28 advertised IDs are roots, which a server never sends.
    assert_eq!(trust_anchors::intermediates().len(), 15);
}

/// Handshakes with a TLS server offering `alpn`, whose certificate is self-signed for `localhost`.
async fn connect_to_self_signed(trust_server: bool, sni: &str, alpn: &[&[u8]]) -> io::Result<()> {
    let (mut tls, roots) = self_signed_tls();
    tls.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(tcp).await;
    });

    let roots: Option<Arc<RootCertStore>> = trust_server.then_some(roots);
    let connector = TlsConnector::new(roots.as_ref())?;
    let tcp = TcpStream::connect(addr).await?;
    connector.connect(sni, tcp).await.map(drop)
}

#[tokio::test]
async fn trusted_certificate_completes_the_handshake() {
    connect_to_self_signed(true, "localhost", &[b"h2"])
        .await
        .unwrap();
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let err = connect_to_self_signed(false, "localhost", &[b"h2"])
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("UnknownIssuer"), "{err}");
}

#[tokio::test]
async fn certificate_for_another_name_is_rejected() {
    let err = connect_to_self_signed(true, "example.com", &[b"h2"])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("not valid for name"), "{err}");
}

#[tokio::test]
async fn server_that_negotiates_no_alpn_is_rejected() {
    let err = connect_to_self_signed(true, "localhost", &[])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("ALPN"), "{err}");
}
