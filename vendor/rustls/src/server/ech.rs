//! RFC 9849 Server-side Encrypted Client Hello (ECH) support.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use pki_types::{DnsName, EchConfigListBytes};

use crate::crypto::hpke::{EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkeSuite};
use crate::enums::{AlertDescription, HandshakeType, ProtocolVersion};
use crate::error::{EncryptedClientHelloError, Error, PeerMisbehaved};
use crate::log::{debug, trace};
use crate::msgs::base::{Payload, PayloadU16};
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::{ExtensionType, HpkeAead, HpkeKdf};
use crate::msgs::handshake::{
    ClientHelloPayload, EchConfigContents, EchConfigPayload, EncryptedClientHello,
    HandshakeMessagePayload, HandshakePayload, HpkeKeyConfig, HpkeSymmetricCipherSuite, Random,
};
use crate::msgs::message::{Message, MessagePayload};

use super::hs::ServerContext;

const ECH_EXTENSION_TYPE: u16 = 0xfe0d;
const ECH_OUTER_EXTENSIONS_TYPE: u16 = 0xfd00;

/// Single server-side ECH key entry (one `ECHConfig` + matching HPKE private key).
pub struct ServerEchKey {
    config: EchConfigPayload,
    config_id: u8,
    hpke_info: Vec<u8>,
    private_key: HpkePrivateKey,
    suites: Vec<&'static dyn Hpke>,
}

impl fmt::Debug for ServerEchKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerEchKey")
            .field("config_id", &self.config_id)
            .field("suites", &self.suites.len())
            .finish()
    }
}

impl ServerEchKey {
    /// Construct a [`ServerEchKey`] from a serialized `ECHConfigList` (containing one
    /// supported v18 `ECHConfig`) and its matching raw HPKE KEM private key.
    ///
    /// Performs an HPKE self-test at construction time to verify that `private_key`
    /// matches the `public_key` embedded in the `ECHConfig`.
    pub fn new(
        ech_config_list: EchConfigListBytes<'_>,
        private_key: HpkePrivateKey,
        hpke_suites: &[&'static dyn Hpke],
    ) -> Result<Self, Error> {
        let configs = Vec::<EchConfigPayload>::read(&mut Reader::init(&ech_config_list)).map_err(
            |_| Error::InvalidEncryptedClientHello(EncryptedClientHelloError::InvalidConfigList),
        )?;

        let mut selected: Option<(EchConfigPayload, &EchConfigContents)> = None;
        for cfg in &configs {
            if let EchConfigPayload::V18(contents) = cfg {
                if contents.has_unknown_mandatory_extension() || contents.has_duplicate_extension()
                {
                    continue;
                }
                selected = Some((cfg.clone(), contents));
                break;
            }
        }
        let (config, contents) = selected
            .ok_or(Error::InvalidEncryptedClientHello(EncryptedClientHelloError::NoCompatibleConfig))?;

        let key_config = &contents.key_config;
        let mut suites = Vec::new();
        for sym in &key_config.symmetric_cipher_suites {
            if sym.aead_id.tag_len().is_none() {
                continue;
            }
            let want = HpkeSuite {
                kem: key_config.kem_id,
                sym: *sym,
            };
            if let Some(&hpke) = hpke_suites.iter().find(|h| h.suite() == want) {
                if !suites.iter().any(|existing: &&dyn Hpke| existing.suite() == want) {
                    suites.push(hpke);
                }
            }
        }
        if suites.is_empty() {
            return Err(EncryptedClientHelloError::NoCompatibleConfig.into());
        }

        let mut hpke_info = Vec::with_capacity(128);
        hpke_info.extend_from_slice(b"tls ech\0");
        config.encode(&mut hpke_info);

        // Self-test that `private_key` matches `key_config.public_key`.
        let probe_suite = suites[0];
        let pub_key = crate::crypto::hpke::HpkePublicKey(key_config.public_key.0.clone());
        let (enc, ct) = probe_suite.seal(&hpke_info, b"ech-key-check", b"ok", &pub_key)?;
        let pt = probe_suite
            .open(&enc, &hpke_info, b"ech-key-check", &ct, &private_key)
            .map_err(|_| {
                Error::General("ECH private key does not match ECHConfig public key".into())
            })?;
        if pt != b"ok" {
            return Err(Error::General(
                "ECH private key self-test failed".into(),
            ));
        }

        Ok(Self {
            config_id: key_config.config_id,
            config,
            hpke_info,
            private_key,
            suites,
        })
    }

    fn find_suite(&self, sym: HpkeSymmetricCipherSuite) -> Option<&'static dyn Hpke> {
        self.suites
            .iter()
            .copied()
            .find(|hpke| hpke.suite().sym == sym)
    }
}

#[derive(Debug)]
struct ServerEchKeySet {
    keys: Vec<ServerEchKey>,
    retry_configs: Vec<EchConfigPayload>,
}

/// Server-side ECH configuration supporting one or more active ECH keys and
/// zero-downtime in-memory key rotation.
pub struct ServerEchConfig {
    #[cfg(feature = "std")]
    inner: std::sync::RwLock<Arc<ServerEchKeySet>>,
    #[cfg(not(feature = "std"))]
    inner: Arc<ServerEchKeySet>,
}

impl fmt::Debug for ServerEchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let set = self.snapshot();
        f.debug_struct("ServerEchConfig")
            .field("keys", &set.keys)
            .field("retry_configs", &set.retry_configs.len())
            .finish()
    }
}

impl ServerEchConfig {
    fn from_set(set: ServerEchKeySet) -> Self {
        let arc = Arc::new(set);
        Self {
            #[cfg(feature = "std")]
            inner: std::sync::RwLock::new(arc),
            #[cfg(not(feature = "std"))]
            inner: arc,
        }
    }

    fn snapshot(&self) -> Arc<ServerEchKeySet> {
        #[cfg(feature = "std")]
        {
            self.inner
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }
        #[cfg(not(feature = "std"))]
        {
            self.inner.clone()
        }
    }

    /// Create a [`ServerEchConfig`] from one or more [`ServerEchKey`] entries.
    pub fn new(keys: Vec<ServerEchKey>) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(
                Error::InvalidEncryptedClientHello(EncryptedClientHelloError::InvalidConfigList),
            );
        }
        let retry_configs = keys.iter().map(|k| k.config.clone()).collect();
        Ok(Self::from_set(ServerEchKeySet {
            keys,
            retry_configs,
        }))
    }

    /// Create a [`ServerEchConfig`] with one primary active key (advertised in
    /// `retry_configs`) plus zero or more previous keys still accepted during
    /// graceful key rotation.
    pub fn with_previous_keys(active: ServerEchKey, previous: Vec<ServerEchKey>) -> Self {
        let retry_configs = vec![active.config.clone()];
        let mut keys = Vec::with_capacity(1 + previous.len());
        keys.push(active);
        keys.extend(previous);
        Self::from_set(ServerEchKeySet {
            keys,
            retry_configs,
        })
    }

    /// Atomically replace the active/previous ECH key set in place without rebuilding listeners.
    #[cfg(feature = "std")]
    pub fn replace_with(&self, next: &Self) {
        let next_set = next.snapshot();
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = next_set;
    }

    /// Serialized `ECHConfigList` advertised as `retry_configs` on ECH rejection.
    pub fn retry_configs_bytes(&self) -> EchConfigListBytes<'static> {
        let set = self.snapshot();
        EchConfigListBytes::from(set.retry_configs.get_encoding())
    }
}

/// Generate a fresh RFC 9849 `ECHConfigList` and matching HPKE private key.
///
/// The primary suite (`hpke_suites[0]`) determines the KEM (typically `DHKEM_X25519_HKDF_SHA256`),
/// and all symmetric cipher suites in `hpke_suites` sharing that KEM are advertised.
pub fn generate_ech_config(
    config_id: u8,
    public_name: DnsName<'static>,
    maximum_name_length: u8,
    hpke_suites: &[&'static dyn Hpke],
) -> Result<(EchConfigListBytes<'static>, HpkePrivateKey), Error> {
    let primary = *hpke_suites
        .first()
        .ok_or(Error::InvalidEncryptedClientHello(
            EncryptedClientHelloError::NoCompatibleConfig,
        ))?;
    let kem = primary.suite().kem;
    let mut symmetric_cipher_suites = Vec::new();
    for &suite in hpke_suites {
        let s = suite.suite();
        if s.kem == kem
            && s.sym.aead_id.tag_len().is_some()
            && !symmetric_cipher_suites.contains(&s.sym)
        {
            symmetric_cipher_suites.push(s.sym);
        }
    }
    if symmetric_cipher_suites.is_empty() {
        return Err(EncryptedClientHelloError::NoCompatibleConfig.into());
    }

    let (pub_key, priv_key) = primary.generate_key_pair()?;
    let payload = EchConfigPayload::V18(EchConfigContents {
        key_config: HpkeKeyConfig {
            config_id,
            kem_id: kem,
            public_key: PayloadU16::new(pub_key.0),
            symmetric_cipher_suites,
        },
        maximum_name_length,
        public_name,
        extensions: Vec::new(),
    });
    let encoded = vec![payload].get_encoding();
    Ok((EchConfigListBytes::from(encoded), priv_key))
}

/// Per-connection server ECH handshake state.
pub(super) enum ServerEchState {
    /// Server decrypted `ClientHelloInner` and accepted ECH.
    /// `opener` is kept in case a HelloRetryRequest is sent and CH2 needs decryption.
    Accepted {
        opener: Box<dyn HpkeOpener>,
        config_id: u8,
        cipher_suite: HpkeSymmetricCipherSuite,
        inner_client_random: Random,
    },
    /// Client offered `EncryptedClientHello::Outer`, decryption failed, and the server
    /// will continue with `ClientHelloOuter` and include `retry_configs` in EncryptedExtensions.
    Rejected {
        retry_configs: Vec<EchConfigPayload>,
    },
}

/// Process a received `ClientHello` message for server-side ECH.
///
/// Returns `Ok(Some(inner_message))` if ECH was accepted and `inner_message` should
/// replace `outer_msg` for the remainder of the handshake.
/// Returns `Ok(None)` if ECH was not offered or was rejected (proceed with `outer_msg`).
pub(super) fn process_client_hello_ech(
    ech_config: &ServerEchConfig,
    ech_state: &mut Option<ServerEchState>,
    is_retry: bool,
    outer_msg: &Message<'_>,
    cx: &mut ServerContext<'_>,
) -> Result<Option<Message<'static>>, Error> {
    let raw_hs = match &outer_msg.payload {
        MessagePayload::Handshake {
            encoded,
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(_)),
        } => encoded.bytes(),
        _ => return Ok(None),
    };
    if raw_hs.len() < 4 || raw_hs[0] != u8::from(HandshakeType::ClientHello) {
        return Ok(None);
    }
    let raw_body = &raw_hs[4..];

    let parsed_outer = match parse_outer_client_hello(raw_body) {
        Ok(parsed) => parsed,
        Err(alert) => {
            return Err(cx
                .common
                .send_fatal_alert(alert, Error::General("malformed ClientHello for ECH".into())));
        }
    };

    let outer_ech = match parsed_outer.ech {
        OuterEchExt::None => {
            if is_retry && matches!(ech_state, Some(ServerEchState::Accepted { .. })) {
                return Err(cx.common.send_fatal_alert(
                    AlertDescription::MissingExtension,
                    PeerMisbehaved::MissingPskExtensionInSecondClientHello,
                ));
            }
            return Ok(None);
        }
        OuterEchExt::Inner => {
            // Unencrypted ClientHelloInner is invalid on a shared-mode ECH server.
            return Err(cx.common.send_fatal_alert(
                AlertDescription::IllegalParameter,
                Error::General("unexpected unencrypted ECH inner ClientHello".into()),
            ));
        }
        OuterEchExt::Outer(ext) => ext,
    };

    // Build exact ClientHelloOuterAAD by zeroing the ECH payload bytes in-place.
    let mut aad = raw_body.to_vec();
    aad[outer_ech.payload_range.clone()].fill(0);
    let ciphertext = &raw_body[outer_ech.payload_range.clone()];

    if is_retry {
        return match ech_state {
            Some(ServerEchState::Accepted {
                opener,
                config_id,
                cipher_suite,
                inner_client_random,
            }) => {
                // RFC 9849 §7.1: second ClientHelloOuter MUST have empty `enc` and matching
                // config_id & cipher_suite.
                if !outer_ech.enc.is_empty()
                    || outer_ech.config_id != *config_id
                    || outer_ech.cipher_suite != *cipher_suite
                {
                    return Err(cx.common.send_fatal_alert(
                        AlertDescription::IllegalParameter,
                        Error::General("ECH parameters changed after HelloRetryRequest".into()),
                    ));
                }
                let encoded_inner = opener.open(&aad, ciphertext).map_err(|_| {
                    cx.common.send_fatal_alert(
                        AlertDescription::DecryptError,
                        Error::General("failed to decrypt ECH ClientHelloInner2".into()),
                    )
                })?;
                let (inner_msg, inner_random) = build_inner_hello_message(
                    &encoded_inner,
                    parsed_outer.session_id,
                    &parsed_outer.extensions,
                    outer_msg.version,
                )
                .map_err(|alert| {
                    cx.common
                        .send_fatal_alert(alert, Error::General("invalid ECH ClientHelloInner2".into()))
                })?;
                *inner_client_random = inner_random;
                trace!("ECH accepted on retry ClientHello2");
                Ok(Some(inner_msg))
            }
            _ => {
                // CH1 rejected ECH or didn't offer it: continue outer handshake.
                Ok(None)
            }
        };
    }

    // Initial ClientHello (CH1): snapshot current ECH keys once without holding any lock during HPKE.
    let key_set = ech_config.snapshot();
    if outer_ech.enc.is_empty() {
        debug!("ECH rejected: empty enc in initial ClientHello");
        *ech_state = Some(ServerEchState::Rejected {
            retry_configs: key_set.retry_configs.clone(),
        });
        return Ok(None);
    }

    let enc = EncapsulatedSecret(outer_ech.enc.to_vec());
    let key_candidates = key_set
        .keys
        .iter()
        .filter(|k| k.config_id == outer_ech.config_id)
        .chain(
            key_set
                .keys
                .iter()
                .filter(|k| k.config_id != outer_ech.config_id),
        );

    for key in key_candidates {
        let Some(hpke) = key.find_suite(outer_ech.cipher_suite) else {
            continue;
        };
        let Ok(mut opener) = hpke.setup_opener(&enc, &key.hpke_info, &key.private_key) else {
            continue;
        };
        if let Ok(encoded_inner) = opener.open(&aad, ciphertext) {
            let (inner_msg, inner_random) = build_inner_hello_message(
                &encoded_inner,
                parsed_outer.session_id,
                &parsed_outer.extensions,
                outer_msg.version,
            )
            .map_err(|alert| {
                cx.common.send_fatal_alert(
                    alert,
                    Error::General("invalid ECH ClientHelloInner".into()),
                )
            })?;
            debug!("ECH accepted (config_id={})", key.config_id);
            *ech_state = Some(ServerEchState::Accepted {
                opener,
                config_id: outer_ech.config_id,
                cipher_suite: outer_ech.cipher_suite,
                inner_client_random: inner_random,
            });
            return Ok(Some(inner_msg));
        }
    }

    debug!(
        "ECH decryption failed (config_id={}); falling back to ClientHelloOuter with retry_configs",
        outer_ech.config_id
    );
    *ech_state = Some(ServerEchState::Rejected {
        retry_configs: key_set.retry_configs.clone(),
    });
    Ok(None)
}

struct ParsedOuterHello<'a> {
    session_id: &'a [u8],
    extensions: Vec<(u16, &'a [u8])>,
    ech: OuterEchExt<'a>,
}

enum OuterEchExt<'a> {
    None,
    Inner,
    Outer(ParsedOuterEch<'a>),
}

struct ParsedOuterEch<'a> {
    cipher_suite: HpkeSymmetricCipherSuite,
    config_id: u8,
    enc: &'a [u8],
    payload_range: core::ops::Range<usize>,
}

fn parse_outer_client_hello(raw_body: &[u8]) -> Result<ParsedOuterHello<'_>, AlertDescription> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], AlertDescription> {
        let end = pos
            .checked_add(n)
            .ok_or(AlertDescription::DecodeError)?;
        if end > raw_body.len() {
            return Err(AlertDescription::DecodeError);
        }
        let slice = &raw_body[*pos..end];
        *pos = end;
        Ok(slice)
    };

    // legacy_version (2) + random (32)
    let _ = take(&mut pos, 34)?;
    // legacy_session_id
    let sid_len = usize::from(take(&mut pos, 1)?[0]);
    let session_id = take(&mut pos, sid_len)?;
    // cipher_suites
    let cs_len = usize::from(u16::from_be_bytes(
        take(&mut pos, 2)?.try_into().unwrap(),
    ));
    let _ = take(&mut pos, cs_len)?;
    // compression_methods
    let comp_len = usize::from(take(&mut pos, 1)?[0]);
    let _ = take(&mut pos, comp_len)?;

    if pos == raw_body.len() {
        return Ok(ParsedOuterHello {
            session_id,
            extensions: Vec::new(),
            ech: OuterEchExt::None,
        });
    }

    let exts_len = usize::from(u16::from_be_bytes(
        take(&mut pos, 2)?.try_into().unwrap(),
    ));
    let exts_end = pos
        .checked_add(exts_len)
        .ok_or(AlertDescription::DecodeError)?;
    if exts_end != raw_body.len() {
        return Err(AlertDescription::DecodeError);
    }

    let mut extensions = Vec::new();
    let mut ech = OuterEchExt::None;

    while pos < exts_end {
        let ext_start = pos;
        let ext_type = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap());
        let ext_len = usize::from(u16::from_be_bytes(
            take(&mut pos, 2)?.try_into().unwrap(),
        ));
        let body_start = pos;
        let ext_body = take(&mut pos, ext_len)?;
        let ext_end = pos;

        extensions.push((ext_type, &raw_body[ext_start..ext_end]));

        if ext_type == ECH_EXTENSION_TYPE {
            if !matches!(ech, OuterEchExt::None) {
                return Err(AlertDescription::IllegalParameter);
            }
            if ext_body.is_empty() {
                return Err(AlertDescription::DecodeError);
            }
            match ext_body[0] {
                0 => {
                    // outer: kdf_id(2) + aead_id(2) + config_id(1) + enc(u16) + payload(u16)
                    let mut ep = 1usize;
                    if ep + 7 > ext_body.len() {
                        return Err(AlertDescription::DecodeError);
                    }
                    let kdf_id = HpkeKdf::from(u16::from_be_bytes([ext_body[ep], ext_body[ep + 1]]));
                    ep += 2;
                    let aead_id =
                        HpkeAead::from(u16::from_be_bytes([ext_body[ep], ext_body[ep + 1]]));
                    ep += 2;
                    let config_id = ext_body[ep];
                    ep += 1;
                    let enc_len = usize::from(u16::from_be_bytes([ext_body[ep], ext_body[ep + 1]]));
                    ep += 2;
                    if ep + enc_len + 2 > ext_body.len() {
                        return Err(AlertDescription::DecodeError);
                    }
                    let enc = &ext_body[ep..ep + enc_len];
                    ep += enc_len;
                    let payload_len =
                        usize::from(u16::from_be_bytes([ext_body[ep], ext_body[ep + 1]]));
                    ep += 2;
                    if payload_len == 0 || ep + payload_len != ext_body.len() {
                        return Err(AlertDescription::DecodeError);
                    }
                    let payload_abs_start = body_start + ep;
                    let payload_abs_end = payload_abs_start + payload_len;
                    ech = OuterEchExt::Outer(ParsedOuterEch {
                        cipher_suite: HpkeSymmetricCipherSuite { kdf_id, aead_id },
                        config_id,
                        enc,
                        payload_range: payload_abs_start..payload_abs_end,
                    });
                }
                1 => {
                    if ext_body.len() != 1 {
                        return Err(AlertDescription::DecodeError);
                    }
                    ech = OuterEchExt::Inner;
                }
                _ => return Err(AlertDescription::IllegalParameter),
            }
        }
    }

    Ok(ParsedOuterHello {
        session_id,
        extensions,
        ech,
    })
}

fn build_inner_hello_message(
    encoded_inner: &[u8],
    outer_session_id: &[u8],
    outer_extensions: &[(u16, &[u8])],
    record_version: ProtocolVersion,
) -> Result<(Message<'static>, Random), AlertDescription> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], AlertDescription> {
        let end = pos
            .checked_add(n)
            .ok_or(AlertDescription::IllegalParameter)?;
        if end > encoded_inner.len() {
            return Err(AlertDescription::IllegalParameter);
        }
        let slice = &encoded_inner[*pos..end];
        *pos = end;
        Ok(slice)
    };

    let legacy_version = take(&mut pos, 2)?;
    if legacy_version != [0x03, 0x03] {
        return Err(AlertDescription::IllegalParameter);
    }
    let random_bytes = take(&mut pos, 32)?;
    let inner_random = Random::from(<[u8; 32]>::try_from(random_bytes).unwrap());

    // RFC 9849 §5.1: legacy_session_id MUST be empty in EncodedClientHelloInner.
    let inner_sid_len = take(&mut pos, 1)?[0];
    if inner_sid_len != 0 {
        return Err(AlertDescription::IllegalParameter);
    }

    let cs_start = pos;
    let cs_len = usize::from(u16::from_be_bytes(
        take(&mut pos, 2)?.try_into().unwrap(),
    ));
    if cs_len == 0 || cs_len % 2 != 0 {
        return Err(AlertDescription::IllegalParameter);
    }
    let _ = take(&mut pos, cs_len)?;
    let cipher_suites_raw = &encoded_inner[cs_start..pos];

    let comp_start = pos;
    let comp_len = usize::from(take(&mut pos, 1)?[0]);
    if comp_len != 1 {
        return Err(AlertDescription::IllegalParameter);
    }
    let comp_val = take(&mut pos, 1)?[0];
    if comp_val != 0 {
        return Err(AlertDescription::IllegalParameter);
    }
    let compression_raw = &encoded_inner[comp_start..pos];

    let exts_len = usize::from(u16::from_be_bytes(
        take(&mut pos, 2)?.try_into().unwrap(),
    ));
    let exts_raw = take(&mut pos, exts_len)?;

    // RFC 9849 §5.1: all trailing padding bytes MUST be zero.
    if encoded_inner[pos..].iter().any(|&b| b != 0) {
        return Err(AlertDescription::IllegalParameter);
    }

    // Reconstruct extensions, expanding `ech_outer_extensions` (0xfd00) in-place.
    let mut reconstructed_exts = Vec::with_capacity(exts_raw.len() + 128);
    let mut ep = 0usize;
    let mut outer_cursor = 0usize;
    let mut seen_outer_exts_marker = false;

    while ep < exts_raw.len() {
        if ep + 4 > exts_raw.len() {
            return Err(AlertDescription::IllegalParameter);
        }
        let ext_start = ep;
        let ext_type = u16::from_be_bytes([exts_raw[ep], exts_raw[ep + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([exts_raw[ep + 2], exts_raw[ep + 3]]));
        ep += 4;
        if ep + ext_len > exts_raw.len() {
            return Err(AlertDescription::IllegalParameter);
        }
        let ext_body = &exts_raw[ep..ep + ext_len];
        ep += ext_len;

        if ext_type == ECH_OUTER_EXTENSIONS_TYPE {
            if seen_outer_exts_marker || ext_body.is_empty() {
                return Err(AlertDescription::IllegalParameter);
            }
            seen_outer_exts_marker = true;
            let list_len = usize::from(ext_body[0]);
            if list_len == 0 || list_len % 2 != 0 || 1 + list_len != ext_body.len() {
                return Err(AlertDescription::IllegalParameter);
            }
            for chunk in ext_body[1..].chunks_exact(2) {
                let target_type = u16::from_be_bytes([chunk[0], chunk[1]]);
                if target_type == ECH_EXTENSION_TYPE || target_type == ECH_OUTER_EXTENSIONS_TYPE {
                    return Err(AlertDescription::IllegalParameter);
                }
                let mut found = None;
                for (idx, &(outer_t, outer_slice)) in outer_extensions.iter().enumerate().skip(outer_cursor)
                {
                    if outer_t == target_type {
                        found = Some((idx, outer_slice));
                        break;
                    }
                }
                let Some((idx, outer_slice)) = found else {
                    return Err(AlertDescription::IllegalParameter);
                };
                reconstructed_exts.extend_from_slice(outer_slice);
                outer_cursor = idx + 1;
            }
        } else {
            reconstructed_exts.extend_from_slice(&exts_raw[ext_start..ep]);
        }
    }

    if reconstructed_exts.len() > usize::from(u16::MAX) {
        return Err(AlertDescription::IllegalParameter);
    }

    // Assemble reconstructed ClientHelloInner body (with outer's legacy_session_id).
    let body_len = 2
        + 32
        + 1
        + outer_session_id.len()
        + cipher_suites_raw.len()
        + compression_raw.len()
        + 2
        + reconstructed_exts.len();
    if body_len > 0x00ff_ffff {
        return Err(AlertDescription::IllegalParameter);
    }

    let mut raw_hs = Vec::with_capacity(4 + body_len);
    raw_hs.push(u8::from(HandshakeType::ClientHello));
    raw_hs.push(((body_len >> 16) & 0xff) as u8);
    raw_hs.push(((body_len >> 8) & 0xff) as u8);
    raw_hs.push((body_len & 0xff) as u8);
    raw_hs.extend_from_slice(legacy_version);
    raw_hs.extend_from_slice(random_bytes);
    raw_hs.push(outer_session_id.len() as u8);
    raw_hs.extend_from_slice(outer_session_id);
    raw_hs.extend_from_slice(cipher_suites_raw);
    raw_hs.extend_from_slice(compression_raw);
    raw_hs.extend_from_slice(&(reconstructed_exts.len() as u16).to_be_bytes());
    raw_hs.extend_from_slice(&reconstructed_exts);

    // Parse reconstructed ClientHelloInner using rustls's standard ClientHello parser.
    let mut reader = Reader::init(&raw_hs[4..]);
    let inner_hello =
        ClientHelloPayload::read(&mut reader).map_err(|_| AlertDescription::IllegalParameter)?;
    if reader.any_left() {
        return Err(AlertDescription::IllegalParameter);
    }

    // RFC 9849 §7.1 validation:
    // 1. Inner ClientHello MUST contain `encrypted_client_hello` of type `inner`.
    if !matches!(
        inner_hello.encrypted_client_hello,
        Some(EncryptedClientHello::Inner)
    ) {
        return Err(AlertDescription::IllegalParameter);
    }
    // 2. Inner ClientHello MUST offer TLS 1.3 and MUST NOT offer TLS 1.2 or older.
    let Some(versions) = &inner_hello.supported_versions else {
        return Err(AlertDescription::IllegalParameter);
    };
    if !versions.tls13 || versions.tls12 {
        return Err(AlertDescription::IllegalParameter);
    }
    // 3. Inner ClientHello MUST NOT contain `ech_outer_extensions` after decompression.
    if inner_hello.encrypted_client_hello_outer.is_some() {
        return Err(AlertDescription::IllegalParameter);
    }
    let _ = ExtensionType::EncryptedClientHello;

    let msg = Message {
        version: record_version,
        payload: MessagePayload::Handshake {
            encoded: Payload::Owned(raw_hs),
            parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(inner_hello)),
        },
    };
    Ok((msg, inner_random))
}
