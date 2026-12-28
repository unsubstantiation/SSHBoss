//! Verified TLS upgrade for an integrated RDP connection.
//!
//! The caller supplies an already-negotiated RDP stream and the original
//! destination name, not a loopback SSH-forward address. CredSSP must use the
//! returned public key from this same verified connection.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{client::TlsStream, TlsConnector};

use crate::{tls, ProtoError};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Upgrade a negotiated destination-bound stream without substituting the
/// SSH endpoint for the original certificate identity. RDP security negotiation
/// must already have selected TLS before this function is called.
pub async fn upgrade_rdp(
    stream: crate::rdp_transport::RdpStream,
    additional_ca: Option<&[u8]>,
) -> Result<(TlsStream<crate::rdp_transport::RdpStream>, Vec<u8>, Vec<u8>), ProtoError> {
    let server_name = stream.server_name().to_string();
    upgrade(stream, &server_name, additional_ca).await
}

/// Upgrade an RDP stream using chain and hostname verification. `additional_ca`
/// is an optional PEM CA bundle; it never disables verification. The returned
/// public key is the certificate's byte-aligned subjectPublicKey, for CredSSP;
/// the third value is the leaf certificate's DER encoding (used to pin the
/// multitransport UDP sideband to this very certificate).
pub async fn upgrade<S>(
    stream: S,
    destination_name: &str,
    additional_ca: Option<&[u8]>,
) -> Result<(TlsStream<S>, Vec<u8>, Vec<u8>), ProtoError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(destination_name.to_string())
        .map_err(|_| ProtoError::Transport("Invalid RDP server name.".to_string()))?;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = additional_ca {
        let certificates = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ProtoError::Transport("Invalid RDP CA certificate bundle.".to_string()))?;
        if certificates.is_empty() {
            return Err(ProtoError::Transport("Empty RDP CA certificate bundle.".to_string()));
        }
        for cert in certificates {
            roots.add(cert).map_err(|_| ProtoError::Transport("Invalid RDP CA certificate.".to_string()))?;
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| ProtoError::Transport("Cannot configure RDP TLS.".to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // CredSSP does not support TLS session resumption.
    config.resumption = rustls::client::Resumption::disabled();
    let connector = TlsConnector::from(Arc::new(config));
    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(name, stream))
        .await
        .map_err(|_| ProtoError::Transport("RDP TLS handshake timed out.".to_string()))?
        .map_err(|error| ProtoError::Transport(format!("RDP TLS verification failed: {error}")))?;
    let certificate = stream.get_ref().1.peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or_else(|| ProtoError::Transport("RDP server did not provide a certificate.".to_string()))?;
    let public_key = tls::subject_public_key_bytes(certificate.as_ref())?.to_vec();
    let leaf_der = certificate.as_ref().to_vec();
    Ok((stream, public_key, leaf_der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn trusted_server_and_destination_name_are_required() {
        let pki = sshboss_test_support::generate_test_tls_pki(31);
        let (client, server) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::clone(&pki.server_config));
        let (result, accepted) = tokio::join!(upgrade(client, "localhost", Some(&pki.ca_cert_pem)), acceptor.accept(server));
        let (_, public_key, leaf_der) = result.expect("trusted server and matching name");
        assert!(!leaf_der.is_empty(), "leaf certificate DER is returned for multitransport pinning");
        assert!(accepted.is_ok());
        assert_eq!(public_key.len(), 65);
        assert_eq!(public_key[0], 4); // uncompressed P-256 public key

        let (client, server) = tokio::io::duplex(64 * 1024);
        let (result, _) = tokio::join!(upgrade(client, "wrong.example", Some(&pki.ca_cert_pem)), acceptor.accept(server));
        assert!(result.is_err(), "a trusted certificate for another host must not authenticate");

        let (client, server) = tokio::io::duplex(64 * 1024);
        let (result, _) = tokio::join!(upgrade(client, "localhost", None), acceptor.accept(server));
        assert!(result.is_err(), "an untrusted certificate must not authenticate");
    }

    #[tokio::test]
    async fn invalid_or_empty_ca_bundle_is_rejected() {
        let (client, _server) = tokio::io::duplex(1024);
        assert!(upgrade(client, "localhost", Some(b"not a certificate")).await.is_err());
        let (client, _server) = tokio::io::duplex(1024);
        assert!(upgrade(client, "localhost", Some(b"")).await.is_err());
    }
}
