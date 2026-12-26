//! Optional SSH GSSAPI capability gate and RFC 4462 bridges.
//!
//! Default builds keep zero native C/Kerberos dependencies across Linux,
//! Windows, and Android and fail closed whenever GSSAPI authentication or
//! key exchange is requested. Enabling the `gssapi` feature exposes the
//! `GssapiTokenProvider` trait bridged directly to `russh`'s RFC 4462
//! `gssapi-with-mic` state machine, and the synchronous
//! `GssapiKexProvider` trait bridged to the vendored russh GSSAPI
//! key-exchange client (upstream russh has no KEX hook; see
//! `vendor/russh/GSSAPI-KEX.md`).

use crate::ProtoError;

/// Kerberos V5 GSSAPI mechanism OID (`1.2.840.113554.1.2.2`) in DER TLV form.
pub const KRB5_MECHANISM_OID_DER: &[u8] =
    &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// Whether this `sshboss-proto` build compiled with `gssapi-with-mic` support.
pub const fn is_gssapi_supported() -> bool {
    cfg!(feature = "gssapi")
}

/// Whether RFC 4462 GSSAPI key exchange is implemented by the active transport.
///
/// The vendored russh client implements the generic GSSAPI-authenticated
/// DH/ECDH exchange (RFC 4462 Section 2.1) for the bases in
/// [`GSSAPI_KEX_BASES`]; like `gssapi-with-mic` it is only exposed to
/// callers when the `gssapi` feature is enabled.
pub const fn is_gssapi_kex_supported() -> bool {
    cfg!(feature = "gssapi")
}

/// Fails closed when a session explicitly requests GSSAPI authentication
/// or RFC 4462 key exchange on a build without the `gssapi` feature.
pub fn ensure_gssapi_available(require_kex: bool) -> Result<(), ProtoError> {
    if require_kex && !is_gssapi_kex_supported() {
        return Err(ProtoError::Transport(
            "GSSAPI key exchange was requested, but this build was compiled without the 'gssapi' feature."
                .to_string(),
        ));
    }
    if !is_gssapi_supported() {
        return Err(ProtoError::Transport(
            "GSSAPI authentication was requested, but this build was compiled without the 'gssapi' feature."
                .to_string(),
        ));
    }
    Ok(())
}

/// Base64(MD5(DER)) mechanism suffix for an RFC 4462 algorithm name
/// (RFC 4462 Sections 2.3-2.5).
pub fn mechanism_suffix(oid_der: &[u8]) -> String {
    use base64::Engine as _;
    use md5::Md5;
    use sha2::Digest as _;
    base64::engine::general_purpose::STANDARD.encode(Md5::digest(oid_der))
}

/// Supported RFC 4462 GSSAPI kex bases, strongest first. Each base is the
/// algorithm-name prefix; the full name appends [`mechanism_suffix`] for
/// the negotiated mechanism. Group exchange (`gss-gex-*`) is deliberately
/// absent: fixed DH/ECDH groups cover the servers that offer GSSAPI KEX.
pub const GSSAPI_KEX_BASES: &[&str] = &[
    "gss-curve25519-sha256-",
    "gss-nistp256-sha256-",
    "gss-nistp384-sha384-",
    "gss-nistp521-sha512-",
    "gss-group16-sha512-",
    "gss-group14-sha256-",
    "gss-group14-sha1-",
    "gss-group1-sha1-",
];

/// Builds the full GSSAPI kex algorithm names for the given mechanism
/// OID DERs, in preference order (base first, then mechanism order).
pub fn gssapi_kex_names(mechanism_oids: &[Vec<u8>]) -> Vec<russh::kex::Name> {
    let mut out = Vec::new();
    for base in GSSAPI_KEX_BASES {
        for oid in mechanism_oids {
            let full = format!("{base}{}", mechanism_suffix(oid));
            if let Some(name) = russh::kex::Name::from_gssapi_name(&full) {
                out.push(name);
            }
        }
    }
    out
}

/// Pluggable GSSAPI / SSPI security-context provider for `gssapi-with-mic`.
#[async_trait::async_trait]
pub trait GssapiTokenProvider: Send + Sync {
    /// DER-encoded mechanism OIDs offered by this provider (defaults to KRB5).
    fn mechanism_oids(&self) -> Vec<Vec<u8>> {
        vec![KRB5_MECHANISM_OID_DER.to_vec()]
    }

    /// Advances the GSSAPI security context one step.
    /// Returns `Ok(GssapiExchangeStep::Continue(token))` while handshaking, or
    /// `Ok(GssapiExchangeStep::Complete { token, mic })` once established.
    async fn step(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<Vec<u8>>,
        mic_data: Vec<u8>,
    ) -> Result<GssapiExchangeStep, ProtoError>;
}

/// Pluggable GSSAPI / SSPI security-context provider for RFC 4462 key
/// exchange. Synchronous counterpart of [`GssapiTokenProvider`] because
/// the vendored russh KEX state machine is synchronous; one instance
/// serves exactly one key exchange.
pub trait GssapiKexProvider: Send {
    /// DER-encoded mechanism OIDs offered by this provider (defaults to KRB5).
    fn mechanism_oids(&self) -> Vec<Vec<u8>> {
        vec![KRB5_MECHANISM_OID_DER.to_vec()]
    }

    /// Advances the key-exchange security context one step. `mic_data` is
    /// unused for token steps (pass an empty slice); the exchange-hash
    /// MIC is produced by [`Self::mic`] once the hash exists.
    fn step(
        &mut self,
        selected_mechanism: Option<Vec<u8>>,
        input_token: Option<&[u8]>,
        mic_data: &[u8],
    ) -> Result<GssapiExchangeStep, ProtoError>;

    /// Computes the MIC over the RFC 4462 exchange hash with the
    /// established context.
    fn mic(&mut self, data: &[u8]) -> Result<Vec<u8>, ProtoError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GssapiExchangeStep {
    Continue(Vec<u8>),
    Complete {
        token: Option<Vec<u8>>,
        mic: Option<Vec<u8>>,
    },
}

#[cfg(feature = "gssapi")]
pub(crate) mod russh_bridge {
    use super::{GssapiExchangeStep, GssapiKexProvider, GssapiTokenProvider, mechanism_suffix};
    use crate::ProtoError;

    #[derive(Debug, thiserror::Error)]
    pub enum RusshGssError {
        #[error(transparent)]
        Send(#[from] russh::SendError),
        #[error("{0}")]
        Proto(#[from] ProtoError),
    }

    pub struct ProviderAdapter<'a> {
        pub provider: &'a mut dyn GssapiTokenProvider,
    }

    impl russh::GssapiAuthenticator for ProviderAdapter<'_> {
        type Error = RusshGssError;

        async fn gssapi_step(
            &mut self,
            selected_mechanism: Option<Vec<u8>>,
            input_token: Option<Vec<u8>>,
            mic_data: Vec<u8>,
        ) -> Result<russh::GssapiStep, Self::Error> {
            match self
                .provider
                .step(selected_mechanism, input_token, mic_data)
                .await?
            {
                GssapiExchangeStep::Continue(token) => {
                    Ok(russh::GssapiStep::Continue { token })
                }
                GssapiExchangeStep::Complete { token, mic } => {
                    Ok(russh::GssapiStep::Complete { token, mic })
                }
            }
        }
    }

    /// Adapts an owned synchronous [`GssapiKexProvider`] to the vendored
    /// russh KEX provider trait. `None` models "no usable context": every
    /// operation fails, so a negotiated GSSAPI method whose mechanism no
    /// provider recognizes fails the exchange instead of proceeding.
    pub struct KexProviderAdapter(pub Option<Box<dyn GssapiKexProvider>>);

    impl russh::GssapiKexProvider for KexProviderAdapter {
        fn mechanism_for_suffix(&self, suffix: &str) -> Option<Vec<u8>> {
            self.0
                .as_ref()?
                .mechanism_oids()
                .into_iter()
                .find(|oid| mechanism_suffix(oid) == suffix)
        }

        fn step(
            &mut self,
            selected_mechanism: Option<Vec<u8>>,
            input_token: Option<&[u8]>,
            mic_data: &[u8],
        ) -> Result<russh::GssapiStep, String> {
            let provider = self
                .0
                .as_mut()
                .ok_or_else(|| "GSSAPI KEX provider unavailable".to_string())?;
            match provider
                .step(selected_mechanism, input_token, mic_data)
                .map_err(|e| e.to_string())?
            {
                GssapiExchangeStep::Continue(token) => {
                    Ok(russh::GssapiStep::Continue { token })
                }
                GssapiExchangeStep::Complete { token, mic } => {
                    Ok(russh::GssapiStep::Complete { token, mic })
                }
            }
        }

        fn mic(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
            let provider = self
                .0
                .as_mut()
                .ok_or_else(|| "GSSAPI KEX provider unavailable".to_string())?;
            provider.mic(data).map_err(|e| e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gssapi_kex_support_matches_feature() {
        assert_eq!(is_gssapi_kex_supported(), cfg!(feature = "gssapi"));
        assert_eq!(ensure_gssapi_available(true).is_ok(), cfg!(feature = "gssapi"));
    }

    #[test]
    fn mechanism_suffix_matches_rfc4462_kerberos_vector() {
        assert_eq!(
            mechanism_suffix(KRB5_MECHANISM_OID_DER),
            "toWM5Slw5Ew8Mqkay+al2g=="
        );
    }

    #[test]
    fn gssapi_kex_names_build_for_kerberos() {
        let names = gssapi_kex_names(&[KRB5_MECHANISM_OID_DER.to_vec()]);
        assert_eq!(names.len(), GSSAPI_KEX_BASES.len());
        assert_eq!(
            names.first().map(|n| n.as_ref()),
            Some("gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==")
        );
        assert!(
            russh::kex::Name::try_from("gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==").is_ok()
        );
        assert!(russh::kex::Name::try_from("gss-group1-sha1-short").is_err());
    }
}
