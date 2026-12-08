use super::trust_anchors::CHROME_TRUST_ANCHOR_IDS;
use super::verify::ServerVerifier;
use super::webpki::root_store;
use boring::error::ErrorStack;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, Ssl, SslAlert, SslContext,
    SslContextBuilder, SslMethod, SslSignatureAlgorithm, SslVerifyError, SslVerifyMode, SslVersion,
};
use foreign_types::ForeignTypeRef;
use parking_lot::Mutex;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use std::io::{self, Write};
use std::ptr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_boring::{HandshakeError, SslStreamBuilder};

pub(crate) type TlsStream<S> = tokio_boring::SslStream<S>;

const ALPN_H2: &[u8] = b"h2";
/// Chrome offers HTTP/1.1 as well; `connect` still requires the server to pick `h2`.
const ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";
const CIPHER_LIST: &str = "ALL:!aPSK:!ECDSA+SHA1:!3DES";
const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";
const VERIFY_ALGORITHMS: &[SslSignatureAlgorithm] = &[
    SslSignatureAlgorithm::ML_DSA_44,
    SslSignatureAlgorithm::ML_DSA_65,
    SslSignatureAlgorithm::ML_DSA_87,
    SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256,
    SslSignatureAlgorithm::RSA_PKCS1_SHA256,
    SslSignatureAlgorithm::ECDSA_SECP384R1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA384,
    SslSignatureAlgorithm::RSA_PKCS1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA512,
    SslSignatureAlgorithm::RSA_PKCS1_SHA512,
];

/// TLS client for the TCP transports. It owns every call into the TLS library, so replacing the
/// library changes only this module.
///
/// Its ClientHello is the one Chrome sends, built by the same BoringSSL with the settings of
/// Chromium's `SSLClientSocketImpl`, so a proxy session is not singled out by its TLS fingerprint.
/// Certificates are still verified against the WebPKI roots.
///
/// Mirrors Chrome 159. Re-check `tls::tests` against a capture of a current Chrome when updating
/// `boring` or the trust anchor list.
pub(crate) struct TlsConnector {
    context: SslContext,
    verifier: Arc<ServerVerifier>,
}

impl TlsConnector {
    /// Trusts `custom_roots`, or else the bundled WebPKI roots.
    pub(crate) fn new(custom_roots: Option<&Arc<RootCertStore>>) -> io::Result<Self> {
        Ok(Self {
            context: chrome_context().map_err(config_error)?,
            verifier: Arc::new(ServerVerifier::new(root_store(custom_roots))?),
        })
    }

    /// Handshakes as `sni` and fails unless the server negotiates ALPN `h2`.
    pub(crate) async fn connect<S>(&self, sni: &str, stream: S) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let server_name = ServerName::try_from(sni.to_owned()).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid SNI: {e}"))
        })?;
        let cert_error = Arc::new(Mutex::new(None));
        let ssl = self
            .new_ssl(sni, server_name, Arc::clone(&cert_error))
            .map_err(config_error)?;

        let stream = SslStreamBuilder::new(ssl, stream)
            .connect()
            .await
            .map_err(|e| match cert_error.lock().take() {
                Some(cert_error) => io::Error::new(io::ErrorKind::InvalidData, cert_error),
                None => handshake_error(e),
            })?;
        let negotiated = stream.ssl().selected_alpn_protocol();
        if negotiated != Some(ALPN_H2) {
            let got = negotiated.map(String::from_utf8_lossy);
            return Err(io::Error::other(format!(
                "server did not negotiate ALPN h2 (got {got:?})"
            )));
        }
        Ok(stream)
    }

    fn new_ssl(
        &self,
        sni: &str,
        server_name: ServerName<'static>,
        cert_error: Arc<Mutex<Option<rustls::Error>>>,
    ) -> Result<Ssl, ErrorStack> {
        let mut ssl = Ssl::new(&self.context)?;
        // Like Chrome, an IP literal is not sent as SNI.
        if matches!(server_name, ServerName::DnsName(_)) {
            ssl.set_hostname(sni)?;
        }
        ssl.set_enable_ech_grease(true);
        // SAFETY: `ssl` is a valid `SSL`; BoringSSL copies the protocol name and the (empty)
        // settings before returning.
        unsafe {
            boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), 1);
            cvt(boring_sys::SSL_add_application_settings(
                ssl.as_ptr(),
                ALPN_H2.as_ptr(),
                ALPN_H2.len(),
                ptr::null(),
                0,
            ))?;
        }

        let verifier = Arc::clone(&self.verifier);
        ssl.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            verifier.verify(ssl, &server_name).map_err(|e| {
                *cert_error.lock() = Some(e);
                SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE)
            })
        });
        Ok(ssl)
    }
}

fn chrome_context() -> Result<SslContext, ErrorStack> {
    let mut ctx = SslContextBuilder::new(SslMethod::tls())?;
    ctx.set_grease_enabled(true);
    ctx.set_permute_extensions(true);
    ctx.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    ctx.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    ctx.set_strict_cipher_list(CIPHER_LIST)?;
    ctx.set_curves_list(GROUPS)?;
    ctx.set_verify_algorithm_prefs(VERIFY_ALGORITHMS)?;
    ctx.enable_signed_cert_timestamps();
    ctx.enable_ocsp_stapling();
    ctx.add_certificate_compression_algorithm(BrotliCertificates)?;
    ctx.set_alpn_protos(ALPN_WIRE)?;
    // SAFETY: `ctx` is a valid `SSL_CTX`; BoringSSL copies the ID list before returning.
    unsafe {
        cvt(boring_sys::SSL_CTX_set1_requested_trust_anchors(
            ctx.as_ptr(),
            CHROME_TRUST_ANCHOR_IDS.as_ptr(),
            CHROME_TRUST_ANCHOR_IDS.len(),
        ))?;
    }
    Ok(ctx.build())
}

/// Advertising brotli (RFC 8879) means servers do send compressed chains, so it must be real.
struct BrotliCertificates;

impl CertificateCompressor for BrotliCertificates {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W>(&self, mut input: &[u8], output: &mut W) -> io::Result<()>
    where
        W: Write,
    {
        brotli_decompressor::BrotliDecompress(&mut input, output)
    }
}

fn cvt(result: std::ffi::c_int) -> Result<(), ErrorStack> {
    if result == 1 {
        Ok(())
    } else {
        Err(ErrorStack::get())
    }
}

fn config_error(e: ErrorStack) -> io::Error {
    io::Error::other(format!("TLS config error: {e}"))
}

fn handshake_error<S>(e: HandshakeError<S>) -> io::Error {
    let kind = e
        .as_io_error()
        .map_or(io::ErrorKind::InvalidData, io::Error::kind);
    io::Error::new(kind, e.to_string())
}
