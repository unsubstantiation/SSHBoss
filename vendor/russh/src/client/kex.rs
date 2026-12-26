use core::fmt;
use std::cell::RefCell;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;

use bytes::Bytes;
use log::{debug, error, warn};
use ssh_encoding::{Decode, Decoder, Encode};
use ssh_key::{Algorithm, Certificate, Mpint, PublicKey, Signature};

use super::IncomingSshPacket;
use crate::auth::{GssapiKexProvider, GssapiStep};
use crate::client::{Config, NewKeys};
use crate::kex::dh::groups::DhGroup;
use crate::kex::{KEXES, KexAlgorithm, KexAlgorithmImplementor, KexCause, KexProgress};
use crate::keys::agent::AgentSessionBinding;
use crate::keys::key::parse_public_key;
use crate::negotiation::{Names, Select};
use crate::parsing::ensure_end;
use crate::session::Exchange;
use crate::sshbuffer::PacketWriter;
use crate::{CryptoVec, Error, SshId, msg, negotiation, strict_kex_violation};

thread_local! {
    static HASH_BUFFER: RefCell<CryptoVec> = RefCell::new(CryptoVec::new());
}

// RFC 4253 §7.1, §8. The verifier takes the algorithm from the signature
// blob, so it accepts an RSA key when ed25519 was negotiated, and an ssh-rsa
// (SHA-1) signature when rsa-sha2-512 was
fn matches_negotiated_host_key_algorithm(
    negotiated: &Algorithm,
    host_key: &PublicKey,
    signature: &Signature,
) -> bool {
    let key_type_matches = match (negotiated, host_key.algorithm()) {
        // An RSA key's algorithm has no hash. Only the signature's does
        (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
        (negotiated, presented) => *negotiated == presented,
    };
    key_type_matches && signature.algorithm() == *negotiated
}

#[allow(clippy::large_enum_variant)]
enum ClientKexState {
    Created,
    WaitingForGexReply {
        names: Names,
        kex: KexAlgorithm,
    },
    WaitingForDhReply {
        // both KexInit and DH init sent
        names: Names,
        kex: KexAlgorithm,
    },
    WaitingForNewKeys {
        server_host_key: PublicKey,
        server_host_certificate: Option<Certificate>,
        agent_session_binding: Option<AgentSessionBinding>,
        newkeys: NewKeys,
    },
    // RFC 4462 GSSAPI exchange in flight. `kex` is the inner DH/ECDH
    // algorithm whose ephemeral/hash machinery the exchange reuses;
    // `context_complete` tracks the client-side GSS_Init_sec_context
    // state (RFC 4462 Section 2.1 steps 2/5).
    WaitingForGssapiReply {
        names: Names,
        kex: KexAlgorithm,
        provider: Box<dyn GssapiKexProvider>,
        host_key_blob: Option<Bytes>,
        server_host_key: Option<PublicKey>,
        server_host_certificate: Option<Certificate>,
        context_complete: bool,
    },
    // GSSAPI exchange with the "null" host key algorithm: there is no
    // host key to hand to the handler, mirroring the skip-exchange path.
    WaitingForNewKeysNoHostKey {
        newkeys: NewKeys,
    },
}

// Manual Debug: the GSSAPI variant holds a trait-object provider that
// has no Debug impl to derive from.
impl fmt::Debug for ClientKexState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientKexState::Created => write!(f, "Created"),
            ClientKexState::WaitingForGexReply { .. } => write!(f, "WaitingForGexReply"),
            ClientKexState::WaitingForDhReply { .. } => write!(f, "WaitingForDhReply"),
            ClientKexState::WaitingForNewKeys { .. } => write!(f, "WaitingForNewKeys"),
            ClientKexState::WaitingForGssapiReply { .. } => write!(f, "WaitingForGssapiReply"),
            ClientKexState::WaitingForNewKeysNoHostKey { .. } => {
                write!(f, "WaitingForNewKeysNoHostKey")
            }
        }
    }
}

pub(crate) struct ClientKex {
    exchange: Exchange,
    cause: KexCause,
    state: ClientKexState,
    config: Arc<Config>,
}

impl Debug for ClientKex {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ClientKex");
        s.field("cause", &self.cause);
        match self.state {
            ClientKexState::Created => {
                s.field("state", &"created");
            }
            ClientKexState::WaitingForGexReply { .. } => {
                s.field("state", &"waiting for GEX response");
            }
            ClientKexState::WaitingForDhReply { .. } => {
                s.field("state", &"waiting for DH response");
            }
            ClientKexState::WaitingForNewKeys { .. } => {
                s.field("state", &"waiting for NEWKEYS");
            }
            ClientKexState::WaitingForGssapiReply { .. } => {
                s.field("state", &"waiting for GSSAPI reply");
            }
            ClientKexState::WaitingForNewKeysNoHostKey { .. } => {
                s.field("state", &"waiting for NEWKEYS (no host key)");
            }
        }
        s.finish()
    }
}

impl ClientKex {
    pub fn new(
        config: Arc<Config>,
        client_sshid: &SshId,
        server_sshid: &[u8],
        cause: KexCause,
    ) -> Self {
        let exchange = Exchange::new(client_sshid.as_kex_hash_bytes(), server_sshid);
        Self {
            config,
            exchange,
            cause,
            state: ClientKexState::Created,
        }
    }

    /// `Created` is "our KEXINIT is out, the peer's has not arrived".
    pub fn peer_kexinit_received(&self) -> bool {
        !matches!(self.state, ClientKexState::Created)
    }

    /// Whether strict kex was negotiated, as soon as the peer's KEXINIT has
    /// been read (i.e. before the exchange completes).
    pub fn strict_kex(&self) -> bool {
        match self.state {
            ClientKexState::Created => false,
            ClientKexState::WaitingForGexReply { ref names, .. }
            | ClientKexState::WaitingForDhReply { ref names, .. }
            | ClientKexState::WaitingForGssapiReply { ref names, .. } => names.strict_kex(),
            ClientKexState::WaitingForNewKeys { ref newkeys, .. }
            | ClientKexState::WaitingForNewKeysNoHostKey { ref newkeys } => {
                newkeys.names.strict_kex()
            }
        }
    }

    pub fn kexinit(&mut self, output: &mut PacketWriter) -> Result<(), Error> {
        self.exchange.client_kex_init =
            negotiation::write_kex(&self.config.preferred, output, None)?;

        Ok(())
    }

    pub fn step(
        mut self,
        input: Option<&mut IncomingSshPacket>,
        output: &mut PacketWriter,
    ) -> Result<KexProgress<Self>, Error> {
        match self.state {
            ClientKexState::Created => {
                // At this point we expect to read the KEXINIT from the other side

                let Some(input) = input else {
                    return Err(Error::KexInit);
                };
                if input.buffer.first() != Some(&msg::KEXINIT) {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::KexInit);
                }

                let names = {
                    // read algorithms from packet.
                    self.exchange.server_kex_init = input.buffer.clone().into();
                    negotiation::Client::read_kex(
                        &input.buffer,
                        &self.config.preferred,
                        None,
                        None,
                        &self.cause,
                    )?
                };
                debug!("negotiated algorithms: {names:?}");

                // seqno has already been incremented after read()
                if names.strict_kex() && !self.cause.is_rekey() && input.seqn.0 != 1 {
                    return Err(strict_kex_violation(
                        msg::KEXINIT,
                        input.seqn.0 as usize - 1,
                    ));
                }

                // RFC 4462 GSSAPI methods are not in the KEXES registry:
                // they run the inner algorithm's DH/ECDH exchange while a
                // GSSAPI context authenticates the exchange hash. Start
                // that exchange here; the token loop lives in the
                // WaitingForGssapiReply state.
                if let Some((inner_name, suffix)) =
                    crate::kex::gssapi::parse_gssapi_kex_name(names.kex.as_ref())
                {
                    let factory = self
                        .config
                        .gssapi_kex_provider
                        .as_ref()
                        .map(|f| &f.0)
                        .ok_or(Error::KexInit)?;
                    let mut provider = factory();
                    let mechanism = provider
                        .mechanism_for_suffix(suffix)
                        .ok_or(Error::KexInit)?;
                    let inner = crate::kex::Name::try_from(inner_name)
                        .map_err(|_| Error::UnknownAlgo)?;
                    let mut kex = KEXES.get(&inner).ok_or(Error::UnknownAlgo)?.make();
                    // Generate the ephemeral exactly as the plain exchange
                    // would; the INIT packet it writes is discarded because
                    // the GSS INIT carries (token, e) instead.
                    let mut sink = CryptoVec::new();
                    kex.client_dh(&mut self.exchange.client_ephemeral, &mut sink)?;
                    let (token, complete) =
                        gssapi_step(&mut provider, Some(mechanism), None)?;
                    let token = token
                        .filter(|t| !t.is_empty())
                        .ok_or(Error::KexInit)?;
                    output.write_packet(|w| {
                        msg::KEXGSS_INIT.encode(w)?;
                        token.encode(w)?;
                        self.exchange.client_ephemeral.as_slice().encode(w)?;
                        Ok(())
                    })?;
                    self.state = ClientKexState::WaitingForGssapiReply {
                        names,
                        kex,
                        provider,
                        host_key_blob: None,
                        server_host_key: None,
                        server_host_certificate: None,
                        context_complete: complete,
                    };
                    return Ok(KexProgress::NeedsReply {
                        kex: self,
                        reset_seqn: false,
                    });
                }

                let mut kex = KEXES.get(&names.kex).ok_or(Error::UnknownAlgo)?.make();

                if kex.skip_exchange() {
                    // Non-standard no-kex exchange
                    let newkeys = compute_keys(
                        Vec::new(),
                        kex,
                        names.clone(),
                        self.exchange.clone(),
                        self.cause.session_id(),
                    )?;

                    output.write_packet(|w| {
                        msg::NEWKEYS.encode(w)?;
                        Ok(())
                    })?;

                    return Ok(KexProgress::Done {
                        server_host_certificate: None,
                        agent_session_binding: None,
                        newkeys,
                        server_host_key: None,
                    });
                }

                if kex.is_dh_gex() {
                    output.write_packet(|w| {
                        kex.client_dh_gex_init(&self.config.gex, w)?;
                        Ok(())
                    })?;

                    self.state = ClientKexState::WaitingForGexReply { names, kex };
                } else {
                    output.write_packet(|w| {
                        kex.client_dh(&mut self.exchange.client_ephemeral, w)?;
                        Ok(())
                    })?;

                    self.state = ClientKexState::WaitingForDhReply { names, kex };
                }

                Ok(KexProgress::NeedsReply {
                    kex: self,
                    reset_seqn: false,
                })
            }
            ClientKexState::WaitingForGexReply { names, mut kex } => {
                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if input.buffer.first() != Some(&msg::KEX_DH_GEX_GROUP) {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::KexInit);
                }

                #[allow(clippy::indexing_slicing)] // length checked
                let mut r = Decoder::new(&input.buffer[1..])?;

                let prime = Mpint::decode(&mut r)?;
                let generator = Mpint::decode(&mut r)?;
                ensure_end(&r)?;
                debug!("received gex group: prime={prime}, generator={generator}");

                let group = DhGroup {
                    prime: prime.as_bytes().to_vec().into(),
                    generator: generator.as_bytes().to_vec().into(),
                };

                if group.bit_size() < self.config.gex.min_group_size
                    || group.bit_size() > self.config.gex.max_group_size
                {
                    warn!(
                        "DH prime size ({} bits) not within requested range",
                        group.bit_size()
                    );
                    return Err(Error::KexInit);
                }

                let exchange = &mut self.exchange;
                exchange.gex = Some((self.config.gex.clone(), group.clone()));
                kex.dh_gex_set_group(group)?;
                output.write_packet(|w| {
                    kex.client_dh(&mut exchange.client_ephemeral, w)?;
                    Ok(())
                })?;
                self.state = ClientKexState::WaitingForDhReply { names, kex };

                Ok(KexProgress::NeedsReply {
                    kex: self,
                    reset_seqn: false,
                })
            }
            ClientKexState::WaitingForDhReply { mut names, mut kex } => {
                // At this point, we've sent ECDH_INTI and
                // are waiting for the ECDH_REPLY from the server.

                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if names.ignore_guessed {
                    // Ignore the next packet if (1) it follows and (2) it's not the correct guess.
                    debug!("ignoring guessed kex");
                    names.ignore_guessed = false;
                    self.state = ClientKexState::WaitingForDhReply { names, kex };
                    return Ok(KexProgress::NeedsReply {
                        kex: self,
                        reset_seqn: false,
                    });
                }

                if input.buffer.first()
                    != Some(match kex.is_dh_gex() {
                        true => &msg::KEX_DH_GEX_REPLY,
                        false => &msg::KEX_ECDH_REPLY,
                    })
                {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::KexInit);
                }

                #[allow(clippy::indexing_slicing)] // length checked
                let r = &mut Decoder::new(&input.buffer[1..])?;

                // The raw blob is kept as well as the parsed key. It is what
                // goes into the exchange hash below: for a certificate the
                // parsed form is only the key *inside* it, and re-encoding that
                // would hash something the server never sent — a failure that
                // looks like a bad signature and is computed entirely locally,
                // so there is nothing on the wire to compare against.
                let server_host_key_blob = Bytes::decode(r)?;
                let server_host_certificate = if names.host_key_is_certificate {
                    crate::keys::key::check_cert_nesting(&server_host_key_blob)?;
                    let certificate = Certificate::from_bytes(&server_host_key_blob)?;
                    if !certificate.cert_type().is_host() {
                        debug!("server presented a non-host certificate as its host key");
                        return Err(Error::UnknownKey);
                    }
                    Some(certificate)
                } else {
                    None
                };
                let server_host_key = match &server_host_certificate {
                    // The certificate's own signature is checked by the client
                    // against its trusted authorities, not here; what the key
                    // exchange is signed with is the key the certificate
                    // contains. The two are separate proofs and collapsing them
                    // would accept a certificate nobody vouched for.
                    Some(certificate) => PublicKey::new(certificate.public_key().clone(), ""),
                    None => parse_public_key(&server_host_key_blob)?,
                };
                debug!(
                    "received server host key: {:?} (certificate: {})",
                    server_host_key.to_openssh(),
                    server_host_certificate.is_some()
                );

                let server_ephemeral = Bytes::decode(r)?;
                self.exchange
                    .server_ephemeral
                    .extend_from_slice(&server_ephemeral);
                kex.compute_shared_secret(&self.exchange.server_ephemeral)?;

                let mut pubkey_vec = Vec::new();
                server_host_key_blob.encode(&mut pubkey_vec)?;

                let exchange = &self.exchange;
                let hash = HASH_BUFFER.with({
                    |buffer| {
                        let mut buffer = buffer.borrow_mut();
                        buffer.clear();
                        kex.compute_exchange_hash(&pubkey_vec, exchange, &mut buffer)
                    }
                })?;

                let signature_blob = Bytes::decode(r)?;
                let mut signature_reader = Decoder::new(&signature_blob[..])?;
                let signature = Signature::decode(&mut signature_reader)?;
                ensure_end(&signature_reader)?;
                ensure_end(r)?;

                if !matches_negotiated_host_key_algorithm(&names.key, &server_host_key, &signature)
                {
                    debug!(
                        "server host key ({}) or signature ({}) is not of the negotiated algorithm ({})",
                        server_host_key.algorithm(),
                        signature.algorithm(),
                        names.key
                    );
                    return Err(Error::WrongServerSig);
                }

                if let Err(e) =
                    signature::Verifier::verify(&server_host_key, hash.as_ref(), &signature)
                {
                    debug!("wrong server sig: {e:?}");
                    return Err(Error::WrongServerSig);
                }

                let agent_session_binding = (!self.cause.is_rekey()).then(|| {
                    AgentSessionBinding::new(
                        server_host_key_blob.to_vec(),
                        CryptoVec::from(&hash[..]),
                        signature_blob.to_vec(),
                    )
                });
                let newkeys = compute_keys(
                    hash,
                    kex,
                    names.clone(),
                    self.exchange.clone(),
                    self.cause.session_id(),
                )?;

                output.write_packet(|w| {
                    msg::NEWKEYS.encode(w)?;
                    Ok(())
                })?;

                let reset_seqn = newkeys.names.strict_kex() || self.cause.is_strict_rekey();

                self.state = ClientKexState::WaitingForNewKeys {
                    server_host_key,
                    server_host_certificate,
                    agent_session_binding,
                    newkeys,
                };

                Ok(KexProgress::NeedsReply {
                    kex: self,
                    reset_seqn,
                })
            }
            ClientKexState::WaitingForGssapiReply {
                mut names,
                mut kex,
                mut provider,
                mut host_key_blob,
                mut server_host_key,
                mut server_host_certificate,
                mut context_complete,
            } => {
                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if names.ignore_guessed {
                    debug!("ignoring guessed kex");
                    names.ignore_guessed = false;
                    self.state = ClientKexState::WaitingForGssapiReply {
                        names,
                        kex,
                        provider,
                        host_key_blob,
                        server_host_key,
                        server_host_certificate,
                        context_complete,
                    };
                    return Ok(KexProgress::NeedsReply {
                        kex: self,
                        reset_seqn: false,
                    });
                }

                #[allow(clippy::indexing_slicing)] // length checked by first()
                match input.buffer.first() {
                    Some(&msg::KEXGSS_HOSTKEY) => {
                        let r = &mut Decoder::new(&input.buffer[1..])?;
                        let blob = Bytes::decode(r)?;
                        ensure_end(r)?;
                        let (certificate, key) = if names.host_key_is_certificate {
                            crate::keys::key::check_cert_nesting(&blob)?;
                            let certificate = Certificate::from_bytes(&blob)?;
                            if !certificate.cert_type().is_host() {
                                debug!("server presented a non-host certificate as its host key");
                                return Err(Error::UnknownKey);
                            }
                            let key =
                                PublicKey::new(certificate.public_key().clone(), "");
                            (Some(certificate), key)
                        } else {
                            (None, parse_public_key(&blob)?)
                        };
                        host_key_blob = Some(blob);
                        server_host_certificate = certificate;
                        server_host_key = Some(key);
                        self.state = ClientKexState::WaitingForGssapiReply {
                            names,
                            kex,
                            provider,
                            host_key_blob,
                            server_host_key,
                            server_host_certificate,
                            context_complete,
                        };
                        Ok(KexProgress::NeedsReply {
                            kex: self,
                            reset_seqn: false,
                        })
                    }
                    Some(&msg::KEXGSS_CONTINUE) => {
                        // RFC 4462: CONTINUE after the client context
                        // completed is a protocol error.
                        if context_complete {
                            return Err(Error::KexInit);
                        }
                        let r = &mut Decoder::new(&input.buffer[1..])?;
                        let token = Bytes::decode(r)?;
                        ensure_end(r)?;
                        let (out, complete) =
                            gssapi_step(&mut provider, None, Some(&token))?;
                        let out = out.filter(|t| !t.is_empty()).ok_or(Error::KexInit)?;
                        if complete {
                            context_complete = true;
                        }
                        output.write_packet(|w| {
                            msg::KEXGSS_CONTINUE.encode(w)?;
                            out.encode(w)?;
                            Ok(())
                        })?;
                        self.state = ClientKexState::WaitingForGssapiReply {
                            names,
                            kex,
                            provider,
                            host_key_blob,
                            server_host_key,
                            server_host_certificate,
                            context_complete,
                        };
                        Ok(KexProgress::NeedsReply {
                            kex: self,
                            reset_seqn: false,
                        })
                    }
                    Some(&msg::KEXGSS_COMPLETE) => {
                        let r = &mut Decoder::new(&input.buffer[1..])?;
                        let server_ephemeral = Bytes::decode(r)?;
                        let server_mic = Bytes::decode(r)?;
                        let has_final_token = u8::decode(r)? != 0;
                        let final_token = if has_final_token {
                            Some(Bytes::decode(r)?)
                        } else {
                            None
                        };
                        ensure_end(r)?;

                        if context_complete {
                            if has_final_token {
                                return Err(Error::KexInit);
                            }
                        } else {
                            // RFC 4462 step 5: consume the server's final
                            // token; it must complete the context without
                            // producing another token.
                            let Some(final_token) = final_token else {
                                return Err(Error::KexInit);
                            };
                            let (_, complete) =
                                gssapi_step(&mut provider, None, Some(&final_token))?;
                            if !complete {
                                return Err(Error::KexInit);
                            }
                            context_complete = true;
                        }

                        self.exchange.server_ephemeral.clear();
                        self.exchange
                            .server_ephemeral
                            .extend_from_slice(&server_ephemeral);
                        kex.compute_shared_secret(&self.exchange.server_ephemeral)?;

                        let mut pubkey_vec = Vec::new();
                        match &host_key_blob {
                            Some(blob) => blob.encode(&mut pubkey_vec)?,
                            None => {
                                // No HOSTKEY message: the exchange hash
                                // uses the empty string for K_S (RFC 4462
                                // Section 2.1), which is only legitimate
                                // with the "null" host key algorithm.
                                if names.key.to_string() != "null" {
                                    return Err(Error::KexInit);
                                }
                                b"".encode(&mut pubkey_vec)?;
                            }
                        }

                        let exchange = &self.exchange;
                        let hash = HASH_BUFFER.with(|buffer| {
                            let mut buffer = buffer.borrow_mut();
                            buffer.clear();
                            kex.compute_exchange_hash(&pubkey_vec, exchange, &mut buffer)
                        })?;

                        let our_mic = provider.mic(&hash).map_err(|e| {
                            warn!("GSSAPI kex MIC computation failed: {e}");
                            Error::KexInit
                        })?;
                        if our_mic[..] != server_mic[..] {
                            debug!("GSSAPI kex MIC mismatch");
                            return Err(Error::WrongServerSig);
                        }

                        let newkeys = compute_keys(
                            hash,
                            kex,
                            names.clone(),
                            self.exchange.clone(),
                            self.cause.session_id(),
                        )?;

                        output.write_packet(|w| {
                            msg::NEWKEYS.encode(w)?;
                            Ok(())
                        })?;

                        let reset_seqn =
                            newkeys.names.strict_kex() || self.cause.is_strict_rekey();

                        self.state = match server_host_key {
                            Some(server_host_key) => {
                                ClientKexState::WaitingForNewKeys {
                                    server_host_key,
                                    server_host_certificate,
                                    // GSSAPI kex has no host-key signature,
                                    // so there is no agent session binding.
                                    agent_session_binding: None,
                                    newkeys,
                                }
                            }
                            None => ClientKexState::WaitingForNewKeysNoHostKey { newkeys },
                        };

                        Ok(KexProgress::NeedsReply {
                            kex: self,
                            reset_seqn,
                        })
                    }
                    Some(&msg::KEXGSS_ERROR) => {
                        let r = &mut Decoder::new(&input.buffer[1..])?;
                        let major = u32::decode(r)?;
                        let minor = u32::decode(r)?;
                        let message = Bytes::decode(r)?;
                        warn!(
                            "GSSAPI kex error from server (major {major:#x}, minor {minor:#x}): {}",
                            String::from_utf8_lossy(&message)
                        );
                        Err(Error::KexInit)
                    }
                    other => {
                        error!(
                            "Unexpected kex message at this stage: {:?}",
                            other
                        );
                        Err(Error::KexInit)
                    }
                }
            }
            ClientKexState::WaitingForNewKeysNoHostKey { newkeys } => {
                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if input.buffer.first() != Some(&msg::NEWKEYS) {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::Kex);
                }

                #[allow(clippy::indexing_slicing, reason = "length checked")]
                let r = Decoder::new(&input.buffer[1..])?;
                ensure_end(&r)?;

                Ok(KexProgress::Done {
                    server_host_certificate: None,
                    agent_session_binding: None,
                    newkeys,
                    server_host_key: None,
                })
            }
            ClientKexState::WaitingForNewKeys {
                server_host_key,
                server_host_certificate,
                agent_session_binding,
                newkeys,
            } => {
                // At this point the exchange is complete
                // and we're waiting for a KEWKEYS packet
                let Some(input) = input else {
                    return Err(Error::KexInit);
                };

                if input.buffer.first() != Some(&msg::NEWKEYS) {
                    error!(
                        "Unexpected kex message at this stage: {:?}",
                        input.buffer.first()
                    );
                    return Err(Error::Kex);
                }

                #[allow(clippy::indexing_slicing, reason = "length checked")]
                let r = Decoder::new(&input.buffer[1..])?;
                ensure_end(&r)?;

                Ok(KexProgress::Done {
                    server_host_certificate,
                    agent_session_binding,
                    newkeys,
                    server_host_key: Some(server_host_key),
                })
            }
        }
    }
}

/// Runs one GSSAPI token step for the key exchange and normalizes the
/// result to `(output token, context completed)`.
fn gssapi_step(
    provider: &mut Box<dyn GssapiKexProvider>,
    selected_mechanism: Option<Vec<u8>>,
    input_token: Option<&[u8]>,
) -> Result<(Option<Vec<u8>>, bool), Error> {
    match provider.step(selected_mechanism, input_token, &[]) {
        Ok(GssapiStep::Continue { token }) => Ok((Some(token), false)),
        Ok(GssapiStep::Complete { token, .. }) => Ok((token, true)),
        Err(e) => {
            warn!("GSSAPI kex step failed: {e}");
            Err(Error::KexInit)
        }
    }
}

fn compute_keys(
    hash: Vec<u8>,
    kex: KexAlgorithm,
    names: Names,
    exchange: Exchange,
    session_id: Option<&CryptoVec>,
) -> Result<NewKeys, Error> {
    let session_id_ref: &[u8] = match session_id {
        Some(sid) => sid,
        None => &hash,
    };
    // Now computing keys.
    let c = kex.compute_keys(
        session_id_ref,
        &hash,
        names.server_cipher,
        names.client_cipher,
        names.server_mac,
        names.client_mac,
        false,
    )?;
    // The session_id stored in NewKeys is sensitive key material
    // (used in key derivation), so keep it as CryptoVec.
    // On initial exchange the exchange hash becomes the session_id;
    // on rekey we already have it as CryptoVec.
    let session_id_cv = match session_id {
        Some(s) => s.clone(),
        None => {
            let mut cv = CryptoVec::new();
            cv.extend(&hash);
            cv
        }
    };
    Ok(NewKeys {
        exchange,
        names,
        kex,
        key: 0,
        cipher: c,
        session_id: session_id_cv,
    })
}

#[cfg(test)]
mod ecdsa_signature_padding_tests {
    use ssh_encoding::{Decode, Decoder, Encode};
    use ssh_key::Signature;

    // Some servers (Huawei VRP among them) pad ECDSA signature scalars with
    // leading zeros. OpenSSH accepts that, and so must we.
    #[test]
    fn accepts_zero_padded_scalars() {
        let mut scalars = Vec::new();
        [[0, 0, 0].as_slice(), &[0x42; 65]]
            .concat()
            .encode(&mut scalars)
            .unwrap();
        [[0, 0].as_slice(), &[0x80; 66]]
            .concat()
            .encode(&mut scalars)
            .unwrap();
        let mut blob = Vec::new();
        "ecdsa-sha2-nistp521".encode(&mut blob).unwrap();
        scalars.encode(&mut blob).unwrap();

        let mut r = Decoder::new(blob.as_slice()).unwrap();
        Signature::decode(&mut r).unwrap();
        r.ensure_finished().unwrap();
    }
}

#[cfg(test)]
mod negotiated_host_key_algorithm_tests {
    use ssh_key::{Algorithm, HashAlg, PrivateKey, Signature};

    use super::matches_negotiated_host_key_algorithm;

    fn ed25519() -> (PrivateKey, Signature) {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let signature = signature::Signer::try_sign(&key, b"hash").unwrap();
        (key, signature)
    }

    #[test]
    fn accepts_the_negotiated_algorithm() {
        let (key, signature) = ed25519();
        assert!(matches_negotiated_host_key_algorithm(
            &Algorithm::Ed25519,
            key.public_key(),
            &signature
        ));
    }

    #[test]
    fn rejects_a_key_of_another_type() {
        let (key, signature) = ed25519();
        for negotiated in [
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Algorithm::SkEd25519,
        ] {
            assert!(!matches_negotiated_host_key_algorithm(
                &negotiated,
                key.public_key(),
                &signature
            ));
        }
    }

    #[cfg(feature = "key-rsa")]
    #[test]
    fn rejects_an_rsa_signature_with_another_hash() {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Rsa { hash: None }).unwrap();
        let ssh_key::private::KeypairData::Rsa(keypair) = key.key_data() else {
            unreachable!()
        };
        let sign = |hash| -> Signature {
            signature::Signer::try_sign(&(keypair, hash), b"hash".as_slice()).unwrap()
        };
        let sha512 = Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        };

        assert!(matches_negotiated_host_key_algorithm(
            &sha512,
            key.public_key(),
            &sign(Some(HashAlg::Sha512))
        ));
        for hash in [None, Some(HashAlg::Sha256)] {
            assert!(!matches_negotiated_host_key_algorithm(
                &sha512,
                key.public_key(),
                &sign(hash)
            ));
        }
        assert!(!matches_negotiated_host_key_algorithm(
            &Algorithm::Rsa { hash: None },
            key.public_key(),
            &sign(Some(HashAlg::Sha512))
        ));
    }
}
