//! DSSEv1 independent hardware signatures over canonical JSON.
//! The caller supplies the pinned key set and the active policy from its
//! trusted RSL state. The DSSE signature binds that policy, payload type and bytes.

use crate::ed25519_strict::Ed25519Verifier;
use crate::jcs::{canonicalize_value, parse_strict, JcsProfile, JcsValue};
use crate::{DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH};
use p256::ecdsa::signature::{hazmat::PrehashVerifier, Verifier};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DsseError {
    BannedThreshold,
    ThresholdUnmet,
    BackendUnavailable,
    KeyNotHwAttested,
    DuplicatePrincipal,
    JcsCanonicalMismatch,
    PerfBudgetExceeded,
}

impl DsseError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::BannedThreshold => "E_MULTISIG_BANNED_THRESHOLD",
            Self::ThresholdUnmet => "E_MULTISIG_THRESHOLD_UNMET",
            Self::BackendUnavailable => "E_MULTISIG_BACKEND_UNAVAILABLE",
            Self::KeyNotHwAttested => "E_DSSE_KEY_NOT_HW_ATTESTED",
            Self::DuplicatePrincipal => "E_DSSE_DUPLICATE_PRINCIPAL",
            Self::JcsCanonicalMismatch => "E_DSSE_JCS_CANONICAL_MISMATCH",
            Self::PerfBudgetExceeded => "E_PERF_DSSE_MULTISIG",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticatorKind {
    Fido2,
    Piv,
    AppleSe,
    AndroidStrongbox,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SigAlg {
    Ed25519,
    P256,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinnedKey {
    pub principal: String,
    pub keyid: String,
    pub alg: SigAlg,
    pub authenticator: AuthenticatorKind,
    pub pubkey_bytes: Vec<u8>,
    pub attestation_sha256: [u8; 32],
    pub rp_id: String,
    pub origin: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumPolicy {
    pub m: usize,
    pub n: usize,
    pub principals: Vec<String>,
    pub policy_rsl_entry: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivePolicy {
    pub policy: QuorumPolicy,
    pub pinned_keys: Vec<PinnedKey>,
    pub signature_verified: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DsseSignature {
    pub principal: String,
    pub keyid: String,
    pub authenticator: AuthenticatorKind,
    pub alg: SigAlg,
    pub sig_bytes: Vec<u8>,
    pub authenticator_data: Option<Vec<u8>>,
    pub client_data_json: Option<Vec<u8>>,
    pub attestation_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DsseEnvelope {
    pub payload_type: String,
    pub payload_jcs: Vec<u8>,
    pub threshold_scheme: Option<String>,
    pub policy: QuorumPolicy,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuorumReceipt {
    pub verified_principals: Vec<String>,
    pub verified_keyids: Vec<String>,
    pub pae_sha256: [u8; 32],
}

/// FIPS 180-4, sections 5.1.1 and 6.2. Only the tail needs a scratch buffer.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let (blocks, tail) = data.split_at(data.len() / 64 * 64);
    for block in blocks.chunks(64) {
        compress(&mut state, block);
    }
    let mut padding = [0u8; 128];
    let end = if tail.len() < 56 { 64 } else { 128 };
    padding[..tail.len()].copy_from_slice(tail);
    padding[tail.len()] = 0x80;
    padding[end - 8..end].copy_from_slice(&(data.len() as u64).wrapping_mul(8).to_be_bytes());
    for block in padding[..end].chunks(64) {
        compress(&mut state, block);
    }
    let mut digest = [0; 32];
    for (bytes, word) in digest.chunks_mut(4).zip(state) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn compress(state: &mut [u32; 8], block: &[u8]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for (dst, b) in w.iter_mut().zip(block.chunks(4)) {
        *dst = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    }
    for i in 16..64 {
        let (x, y) = (w[i - 15], w[i - 2]);
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, word) in K.into_iter().zip(w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(k).wrapping_add(word);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        [a, b, c, d, e, f, g, h] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (dst, word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *dst = dst.wrapping_add(word);
    }
}

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn b64url_encode_nopad(data: &[u8]) -> String {
    let mut output = String::new();
    let mut bits = 0;
    let mut acc = 0u16;
    for &byte in data {
        acc = (acc << 8) | u16::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            output.push(BASE64URL[((acc >> bits) & 63) as usize] as char);
        }
    }
    if bits > 0 {
        output.push(BASE64URL[((acc << (6 - bits)) & 63) as usize] as char);
    }
    output
}

/// Reject padding, whitespace, impossible lengths and nonzero unused bits.
pub fn b64url_decode(encoded: &str) -> Result<Vec<u8>, DsseError> {
    let mut output = Vec::new();
    let mut bits = 0;
    let mut acc = 0u16;
    for byte in encoded.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(DsseError::JcsCanonicalMismatch),
        };
        acc = (acc << 6) | u16::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((acc >> bits) as u8);
        }
    }
    if bits == 6 || acc & ((1 << bits) - 1) != 0 {
        return Err(DsseError::JcsCanonicalMismatch);
    }
    Ok(output)
}

pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!("DSSEv1 {} {payload_type} {} ", payload_type.len(), payload.len()).into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

fn policy_jcs_bytes(policy: &QuorumPolicy) -> Result<Vec<u8>, DsseError> {
    let m = i64::try_from(policy.m).map_err(|_| DsseError::JcsCanonicalMismatch)?;
    let n = i64::try_from(policy.n).map_err(|_| DsseError::JcsCanonicalMismatch)?;
    let principals = policy.principals.iter().cloned().map(JcsValue::Str).collect();
    let obj = JcsValue::Object(vec![
        ("principals".into(), JcsValue::Array(principals)),
        ("policy_rsl_entry".into(), JcsValue::Str(policy.policy_rsl_entry.clone())),
        ("n".into(), JcsValue::Int(n)), ("m".into(), JcsValue::Int(m)),
    ]);
    canonicalize_value(&obj, JcsProfile::Rfc8785V1, DEFAULT_MAX_DEPTH, DEFAULT_MAX_BYTES)
        .map_err(|_| DsseError::JcsCanonicalMismatch)
}

pub fn dsse_policy_pae_checked(
    payload_type: &str, payload_jcs: &[u8], policy: &QuorumPolicy,
) -> Result<Vec<u8>, DsseError> {
    let jcs = policy_jcs_bytes(policy)?;
    let mut pae = dsse_pae("csl.dsse.policy-bound.v1", &jcs);
    pae.extend(dsse_pae(payload_type, payload_jcs));
    Ok(pae)
}

pub fn dsse_policy_pae(payload_type: &str, payload_jcs: &[u8], policy: &QuorumPolicy) -> Vec<u8> {
    dsse_policy_pae_checked(payload_type, payload_jcs, policy).unwrap_or_default()
}

pub fn dsse_p256_verify(
    sec1_pubkey: &[u8], message: &[u8], sig: &[u8], prehashed: bool,
) -> Result<bool, DsseError> {
    if sig.first() != Some(&0x30) || (prehashed && message.len() != 32) {
        return Ok(false);
    }
    let Ok(parsed) = P256Signature::from_der(sig) else { return Ok(false) };
    if parsed.normalize_s() != parsed || parsed.to_der().as_bytes() != sig {
        return Ok(false);
    }
    let Ok(vk) = P256VerifyingKey::from_sec1_bytes(sec1_pubkey) else { return Ok(false) };
    Ok(if prehashed {
        vk.verify_prehash(message, &parsed).is_ok()
    } else {
        vk.verify(message, &parsed).is_ok()
    })
}

fn banned(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    [b"frost".as_slice(), b"bls"].into_iter().any(|token| {
        bytes.windows(token.len()).enumerate().any(|(i, window)| {
            (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) && window.eq_ignore_ascii_case(token)
        })
    })
}

fn human(s: &str) -> bool {
    s.strip_prefix("human:").is_some_and(|id| (1..=64).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b)))
}

fn keyid(s: &str) -> bool {
    (8..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn validate_envelope(envelope: &DsseEnvelope) -> Result<(), DsseError> {
    let policy = &envelope.policy;
    if banned(&envelope.payload_type) || envelope.threshold_scheme.as_deref().is_some_and(banned) {
        return Err(DsseError::BannedThreshold);
    }
    if !(1..=128).contains(&envelope.payload_type.chars().take(129).count())
        || !(1..=196608).contains(&envelope.payload_jcs.len())
    {
        return Err(DsseError::JcsCanonicalMismatch);
    }
    let mut members = BTreeSet::new();
    if policy.m < 2 || policy.m > policy.n || policy.n > 16 || policy.n != policy.principals.len()
        || policy.policy_rsl_entry.len() != 64
        || !policy.policy_rsl_entry.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || policy.principals.iter().any(|p| !human(p) || !members.insert(p))
        || !(1..=16).contains(&envelope.signatures.len())
    {
        return Err(DsseError::ThresholdUnmet);
    }
    for sig in &envelope.signatures {
        if !human(&sig.principal) || !(24..=192).contains(&sig.sig_bytes.len())
            || (sig.alg == SigAlg::Ed25519 && sig.sig_bytes.len() != 64) {
            return Err(DsseError::ThresholdUnmet);
        }
        if !keyid(&sig.keyid)
            || (sig.authenticator == AuthenticatorKind::Fido2
                && (sig.authenticator_data.is_none() || sig.client_data_json.is_none()))
            || sig.attestation_bytes.as_ref().is_some_and(|v| !(12..=6144).contains(&v.len()))
            || sig.authenticator_data.as_ref().is_some_and(|v| !(37..=3072).contains(&v.len()))
            || sig.client_data_json.as_ref().is_some_and(|v| !(24..=3072).contains(&v.len())) {
            return Err(DsseError::KeyNotHwAttested);
        }
    }
    let profile = JcsProfile::Rfc8785V1;
    let value = parse_strict(&envelope.payload_jcs, profile, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH)
        .map_err(|_| DsseError::JcsCanonicalMismatch)?;
    let canonical = canonicalize_value(&value, profile, DEFAULT_MAX_DEPTH, DEFAULT_MAX_BYTES)
        .map_err(|_| DsseError::JcsCanonicalMismatch)?;
    if canonical != envelope.payload_jcs {
        return Err(DsseError::JcsCanonicalMismatch);
    }
    Ok(())
}

type PinTable<'a> = BTreeMap<(&'a str, &'a str), (&'a PinnedKey, Vec<u8>, Option<Ed25519Verifier>)>;

fn pin_table(keys: &[PinnedKey]) -> Result<PinTable<'_>, DsseError> {
    let reject = DsseError::KeyNotHwAttested;
    let (mut table, mut unique) = (BTreeMap::new(), BTreeSet::new());
    for pin in keys {
        let pair = (pin.principal.as_str(), pin.keyid.as_str());
        if !human(pair.0) || !keyid(pair.1) || table.contains_key(&pair)
            || (pin.authenticator == AuthenticatorKind::Fido2 && (pin.rp_id.is_empty() || pin.origin.is_empty())) {
            return Err(reject);
        }
        let raw = &pin.pubkey_bytes;
        let (canonical, verifier) = match pin.alg {
            SigAlg::Ed25519 => {
                let v = Ed25519Verifier::new(raw).map_err(|_| reject)?.ok_or(reject)?;
                (raw.clone(), Some(v))
            }
            SigAlg::P256 => (
                P256VerifyingKey::from_sec1_bytes(raw).map_err(|_| reject)?.to_sec1_point(true).as_bytes().to_vec(),
                None,
            ),
        };
        if !unique.insert((pin.alg, canonical.clone())) {
            return Err(DsseError::DuplicatePrincipal);
        }
        table.insert(pair, (pin, canonical, verifier));
    }
    Ok(table)
}

fn assertion_message(
    sig: &DsseSignature,
    pinned: &PinnedKey,
    expected_challenge: &str,
) -> Result<Vec<u8>, DsseError> {
    let reject = DsseError::KeyNotHwAttested;
    let auth = sig.authenticator_data.as_deref().ok_or(reject)?;
    let json = sig.client_data_json.as_deref().ok_or(reject)?;
    if auth.len() < 37 || auth[..32] != sha256(pinned.rp_id.as_bytes()) || auth[32] & 0x05 != 0x05 {
        return Err(reject);
    }

    // Single strict parse rejects duplicate fields and inspects values directly.
    // WebAuthn signs the original client bytes, including whitespace and field order.
    let JcsValue::Object(entries) =
        parse_strict(json, JcsProfile::Rfc8785V1, DEFAULT_MAX_BYTES, DEFAULT_MAX_DEPTH).map_err(|_| reject)?
    else {
        return Err(reject);
    };
    let field = |name: &str| entries.iter().find(|(k, _)| k == name).map(|(_, v)| v);
    let str_eq = |name: &str, want: &str| matches!(field(name), Some(JcsValue::Str(s)) if s == want);
    if !str_eq("type", "webauthn.get")
        || !str_eq("origin", pinned.origin.as_str())
        || field("crossOrigin").is_some_and(|v| !matches!(v, JcsValue::Bool(false)))
    {
        return Err(reject);
    }
    if !str_eq("challenge", expected_challenge) {
        return Err(DsseError::JcsCanonicalMismatch);
    }
    let mut message = auth.to_vec();
    message.extend_from_slice(&sha256(json));
    Ok(message)
}

pub fn verify_quorum(envelope: &DsseEnvelope, active: &ActivePolicy) -> Result<QuorumReceipt, DsseError> {
    if !active.signature_verified || active.policy != envelope.policy {
        return Err(DsseError::ThresholdUnmet);
    }
    validate_envelope(envelope)?;
    let keys = pin_table(&active.pinned_keys)?;
    let pae = dsse_policy_pae_checked(&envelope.payload_type, &envelope.payload_jcs, &active.policy)?;
    let pae_sha256 = sha256(&pae);
    let challenge = b64url_encode_nopad(&pae_sha256);
    let (mut verified_principals, mut verified_keyids) = (Vec::new(), Vec::new());
    let mut verified_pubkeys = BTreeSet::new();
    for sig in &envelope.signatures {
        let (pin, key, verifier) = keys.get(&(sig.principal.as_str(), sig.keyid.as_str())).ok_or(DsseError::KeyNotHwAttested)?;
        if pin.authenticator != sig.authenticator || pin.alg != sig.alg || !active.policy.principals.contains(&sig.principal)
            || sig.attestation_bytes.as_ref().is_some_and(|a| sha256(a) != pin.attestation_sha256) {
            return Err(DsseError::KeyNotHwAttested);
        }
        let assertion;
        let message = if sig.authenticator == AuthenticatorKind::Fido2 {
            assertion = assertion_message(sig, pin, &challenge)?;
            &assertion
        } else {
            &pae
        };
        let valid = match sig.alg {
            SigAlg::Ed25519 => verifier.as_ref().is_some_and(|v| v.verify(message, &sig.sig_bytes) == Ok(true)),
            SigAlg::P256 => dsse_p256_verify(key, message, &sig.sig_bytes, false)?,
        };
        if !valid {
            continue;
        }
        if verified_principals.contains(&sig.principal) || verified_keyids.contains(&sig.keyid)
            || !verified_pubkeys.insert((sig.alg, key)) {
            return Err(DsseError::DuplicatePrincipal);
        }
        verified_principals.push(sig.principal.clone());
        verified_keyids.push(sig.keyid.clone());
    }
    if verified_principals.len() < active.policy.m {
        return Err(DsseError::ThresholdUnmet);
    }
    Ok(QuorumReceipt { verified_principals, verified_keyids, pae_sha256 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed25519_strict::verify_ed25519_strict;
    use ed25519_dalek::{Signer, SigningKey};

    const PAYLOAD_TYPE: &str = "application/vnd.csl.mesh-policy+json";
    const PAYLOAD: &[u8] = br#"{"action":"mesh.rotate","epoch":7}"#;
    const GOLDEN_PAE_HEX: &str = "445353457631203336206170706c69636174696f6e2f766e642e63736c2e6d6573682d706f6c6963792b6a736f6e203334207b22616374696f6e223a226d6573682e726f74617465222c2265706f6368223a377d";
    const GOLDEN_PAE_SHA256_HEX: &str = "1caf7f0fc5f8a80874be9f8eb71f2ec41e06bf7635fb9098c95059a44435904e";
    const GOLDEN_CHALLENGE: &str = "HK9_D8X4qAh0vp-Otx8uxB4Gv3Y1-5CYyVBZpEQ1kE4";
    const GOLDEN_AUTH_DATA_HEX: &str = "4277ca2f977b73756ae557d455a1a3f1b0b8eeca813a322f63fc51a0474b359b0500000001";
    const CLIENT: &[u8] = br#"{"type":"webauthn.get","challenge":"HK9_D8X4qAh0vp-Otx8uxB4Gv3Y1-5CYyVBZpEQ1kE4","origin":"https://mesh.example","crossOrigin":false}"#;
    // Ed25519 seeds 11, 22 and 33 (hex), each repeated 32 times.
    const GOLDEN_ED25519_PUB_HEX: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
    const GOLDEN_ED25519_SIG_HEX: &str = "bcb3c9f87f2287b3e842088a9c584632736bffe67d5944bfb28c4ba56f32c019a3664c09a947a81c0e4c52d06f7984851a93bf7485e86464312fd0612337eb04";
    const GOLDEN_ED25519_SIG_B_HEX: &str = "b22d57f5965638e9efc40a5f4747a4db604c4883b1290b25f379c481c51a8a0ec47b5c8ceaca2e787fe3b6809d67cd4e0a21ef836d258b3a177d13aac2aee504";
    const GOLDEN_ED25519_SIG_C_HEX: &str = "609fd9afc50408ef466dbf56b0cd3a2e8a878d112c25c0fbb044627b263f23c8e31803c77bce562958ea15839b5f7bd879533dd31c198d4b58fdfb8f9d90c60a";
    // P-256 scalar 44 (hex) repeated 32 times, RFC 6979, low S.
    const GOLDEN_P256_SEC1_HEX: &str = "025b36890dacbd7c9a96bb74a1ee28b3d2d75b72e09a20ef25cf8e6fd8a9f0350d";
    const GOLDEN_P256_DER_HEX: &str = "3045022100b1bf0ac5634c73d230bb4f60bc1504c48a0cd09ed75bc034792dcc74c9f9a1d6022067f867ed8a98fd064280f73e4e5341f71c9c9b2efa59839a4f2661d535f8598c";
    const GOLDEN_P256_SIG_HEX: &str = "3045022100b1bf0ac5634c73d230bb4f60bc1504c48a0cd09ed75bc034792dcc74c9f9a1d6022067f867ed8a98fd064280f73e4e5341f71c9c9b2efa59839a4f2661d535f8598c";
    const GOLDEN_P256_PAE_SIG_HEX: &str = "30440220178da6726019ace690e8afd4734bc7dd01a481017f4df57d4ff1ec38fafa136402201774f56a6c9208be61aa8a71e95c9f768f4b2ccc170a728e2f763a8787edba59";

    fn hex(s: &str) -> Result<Vec<u8>, DsseError> {
        (0..s.len()).step_by(2).map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| DsseError::BackendUnavailable)
        }).collect()
    }

    fn fixture() -> Result<(DsseEnvelope, ActivePolicy), DsseError> {
        let policy = QuorumPolicy {
            m: 3, n: 5, policy_rsl_entry: "7".repeat(64),
            principals: ('a'..='e').map(|c| format!("human:{c}")).collect(),
        };
        let (mut pins, mut signatures) = (Vec::new(), Vec::new());
        let vectors = [(0x11, GOLDEN_ED25519_SIG_HEX), (0x22, GOLDEN_ED25519_SIG_B_HEX), (0x33, GOLDEN_ED25519_SIG_C_HEX)];
        for (principal, (seed, signature)) in policy.principals.iter().zip(vectors) {
            let keyid = format!("hardware:{principal}");
            let attestation = format!("attestation:{keyid}").into_bytes();
            let public = SigningKey::from_bytes(&[seed; 32]).verifying_key();
            pins.push(PinnedKey {
                principal: principal.clone(), keyid: keyid.clone(), alg: SigAlg::Ed25519,
                authenticator: AuthenticatorKind::Fido2, pubkey_bytes: public.as_bytes().to_vec(),
                attestation_sha256: sha256(&attestation), rp_id: "mesh.example".into(), origin: "https://mesh.example".into(),
            });
            signatures.push(DsseSignature {
                principal: principal.clone(), keyid, alg: SigAlg::Ed25519, authenticator: AuthenticatorKind::Fido2,
                sig_bytes: hex(signature)?, authenticator_data: Some(hex(GOLDEN_AUTH_DATA_HEX)?),
                client_data_json: Some(CLIENT.to_vec()), attestation_bytes: Some(attestation),
            });
        }
        let env = DsseEnvelope {
            payload_type: PAYLOAD_TYPE.into(), payload_jcs: PAYLOAD.to_vec(),
            threshold_scheme: None, policy: policy.clone(), signatures,
        };
        Ok((env, ActivePolicy { policy, pinned_keys: pins, signature_verified: true }))
    }

    // The Python Draft 2020-12 test validates this exact wire image.
    const WIRE: &str = r#"{"payloadType":"application/vnd.csl.mesh-policy+json","payload_jcs_b64":"eyJhY3Rpb24iOiJtZXNoLnJvdGF0ZSIsImVwb2NoIjo3fQ",
        "policy":{"m":3,"n":5,"principals":["human:a","human:b","human:c","human:d","human:e"],"policy_rsl_entry":"7777777777777777777777777777777777777777777777777777777777777777"},
        "signatures":[
        {"principal":"human:a","keyid":"hardware:human:a","authenticator":"fido2","alg":"ed25519",
         "sig_b64":"vLPJ-H8ih7PoQgiKnFhGMnNr_-Z9WUS_soxLpW8ywBmjZkwJqUeoHA5MUtBveYSFGpO_dIXoZGQxL9BhIzfrBA","attestation_b64":"YXR0ZXN0YXRpb246aGFyZHdhcmU6aHVtYW46YQ",
         "authenticator_data_b64":"QnfKL5d7c3Vq5VfUVaGj8bC47sqBOjIvY_xRoEdLNZsFAAAAAQ",
         "client_data_json_b64":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiSEs5X0Q4WDRxQWgwdnAtT3R4OHV4QjRHdjNZMS01Q1l5VkJacEVRMWtFNCIsIm9yaWdpbiI6Imh0dHBzOi8vbWVzaC5leGFtcGxlIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"},
        {"principal":"human:b","keyid":"hardware:human:b","authenticator":"fido2","alg":"ed25519",
         "sig_b64":"si1X9ZZWOOnvxApfR0ek22BMSIOxKQsl83nEgcUaig7Ee1yM6soueH_jtoCdZ81OCiHvg20lizoXfROqwq7lBA","attestation_b64":"YXR0ZXN0YXRpb246aGFyZHdhcmU6aHVtYW46Yg",
         "authenticator_data_b64":"QnfKL5d7c3Vq5VfUVaGj8bC47sqBOjIvY_xRoEdLNZsFAAAAAQ",
         "client_data_json_b64":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiSEs5X0Q4WDRxQWgwdnAtT3R4OHV4QjRHdjNZMS01Q1l5VkJacEVRMWtFNCIsIm9yaWdpbiI6Imh0dHBzOi8vbWVzaC5leGFtcGxlIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"},
        {"principal":"human:c","keyid":"hardware:human:c","authenticator":"fido2","alg":"ed25519",
         "sig_b64":"YJ_Zr8UECO9Gbb9WsM06LoqHjREsJcD7sERieyY_I8jjGAPHe85WKVjqFYObX3vYeVM90xwZjUtY_fuPnZDGCg","attestation_b64":"YXR0ZXN0YXRpb246aGFyZHdhcmU6aHVtYW46Yw",
         "authenticator_data_b64":"QnfKL5d7c3Vq5VfUVaGj8bC47sqBOjIvY_xRoEdLNZsFAAAAAQ",
         "client_data_json_b64":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiSEs5X0Q4WDRxQWgwdnAtT3R4OHV4QjRHdjNZMS01Q1l5VkJacEVRMWtFNCIsIm9yaWdpbiI6Imh0dHBzOi8vbWVzaC5leGFtcGxlIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"}]}"#;

    #[test]
    fn wire_fixture() -> Result<(), DsseError> {
        let (env, _) = fixture()?;
        let mut signatures = Vec::new();
        for s in &env.signatures {
            assert_eq!((s.alg, s.authenticator), (SigAlg::Ed25519, AuthenticatorKind::Fido2));
            let encode = |v: &Option<Vec<u8>>| b64url_encode_nopad(v.as_deref().unwrap_or_default());
            signatures.push(serde_json::json!({
                "principal": s.principal, "keyid": s.keyid, "alg": "ed25519", "authenticator": "fido2",
                "sig_b64": b64url_encode_nopad(&s.sig_bytes), "attestation_b64": encode(&s.attestation_bytes),
                "client_data_json_b64": encode(&s.client_data_json), "authenticator_data_b64": encode(&s.authenticator_data)
            }));
        }
        let wire = serde_json::json!({
            "payloadType": env.payload_type, "payload_jcs_b64": b64url_encode_nopad(&env.payload_jcs),
            "policy": {"m": env.policy.m, "n": env.policy.n, "principals": env.policy.principals,
                       "policy_rsl_entry": env.policy.policy_rsl_entry}, "signatures": signatures
        });
        assert_eq!(serde_json::from_str::<serde_json::Value>(WIRE).ok(), Some(wire));
        Ok(())
    }

    #[test]
    fn sha_padding_and_unpadded_base64() -> Result<(), DsseError> {
        assert_eq!(sha256(&[]).as_slice(), hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")?);
        assert_eq!(sha256(&[b'a'; 56]).as_slice(), hex("b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a")?);
        for len in 0..=PAYLOAD.len() {
            let data = &PAYLOAD[..len];
            assert_eq!(b64url_decode(&b64url_encode_nopad(data))?, data);
        }
        Ok(())
    }

    #[test]
    fn golden_pae_and_assertions() -> Result<(), DsseError> {
        assert_eq!(dsse_pae(PAYLOAD_TYPE, PAYLOAD), hex(GOLDEN_PAE_HEX)?);
        let (env, keys) = fixture()?;
        let pae = dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, &env.policy);
        assert_eq!(dsse_policy_pae_checked(PAYLOAD_TYPE, PAYLOAD, &env.policy)?, pae);
        assert_eq!(sha256(&pae).as_slice(), hex(GOLDEN_PAE_SHA256_HEX)?);
        assert_eq!(b64url_encode_nopad(&sha256(&pae)), GOLDEN_CHALLENGE);
        assert_eq!(b64url_decode(GOLDEN_CHALLENGE)?, sha256(&pae));
        for bad in ["A", "AA=", "AB", "A+", "A/", "A A"] { assert!(b64url_decode(bad).is_err()); }
        assert_eq!(keys.pinned_keys[0].pubkey_bytes, hex(GOLDEN_ED25519_PUB_HEX)?);
        let receipt = verify_quorum(&env, &keys)?;
        assert_eq!(receipt.verified_principals, env.policy.principals[..3]);
        assert_eq!(receipt.verified_keyids, ["hardware:human:a", "hardware:human:b", "hardware:human:c"]);
        assert_eq!(receipt.pae_sha256, sha256(&pae));
        let msg = assertion_message(&env.signatures[0], &keys.pinned_keys[0], GOLDEN_CHALLENGE)?;
        for (byte, signature) in [0x11, 0x22, 0x33].into_iter()
            .zip([GOLDEN_ED25519_SIG_HEX, GOLDEN_ED25519_SIG_B_HEX, GOLDEN_ED25519_SIG_C_HEX]) {
            let (sk, sig) = (SigningKey::from_bytes(&[byte; 32]), hex(signature)?);
            assert_eq!(sk.sign(&msg).to_bytes().as_slice(), sig);
            assert_eq!(verify_ed25519_strict(sk.verifying_key().as_bytes(), &msg, &sig), Ok(true));
        }
        let (key, sig) = (hex(GOLDEN_P256_SEC1_HEX)?, hex(GOLDEN_P256_DER_HEX)?);
        assert!(dsse_p256_verify(&key, &msg, &sig, false)? && dsse_p256_verify(&key, &sha256(&msg), &sig, true)?);
        assert!(!dsse_p256_verify(&key, &msg, &sig, true)? && !dsse_p256_verify(&key, &pae, &sig, false)?);
        Ok(())
    }

    #[test]
    fn policy_pae_uses_rfc8785_jcs() -> Result<(), DsseError> {
        let pol = QuorumPolicy {
            m: 2, n: 3, policy_rsl_entry: "a\"\\\x08".into(),
            principals: vec!["human:b".into(), "human:a".into()],
        };
        let want_jcs = br#"{"m":2,"n":3,"policy_rsl_entry":"a\"\\\b","principals":["human:b","human:a"]}"#;
        let mut want = dsse_pae("csl.dsse.policy-bound.v1", want_jcs);
        want.extend(dsse_pae(PAYLOAD_TYPE, PAYLOAD));
        assert_eq!(dsse_policy_pae_checked(PAYLOAD_TYPE, PAYLOAD, &pol)?, want);
        assert_eq!(dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, &pol), want);
        let bad = QuorumPolicy { m: usize::MAX, ..pol };
        assert_eq!(dsse_policy_pae_checked(PAYLOAD_TYPE, PAYLOAD, &bad), Err(DsseError::JcsCanonicalMismatch));
        assert!(dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, &bad).is_empty());
        Ok(())
    }

    #[test]
    fn p256_requires_low_s_and_canonical_der() -> Result<(), DsseError> {
        let (mut env, mut active) = fixture()?;
        let key = hex(GOLDEN_P256_SEC1_HEX)?;
        active.pinned_keys[1].alg = SigAlg::P256; active.pinned_keys[1].pubkey_bytes = key.clone();
        env.signatures[1].alg = SigAlg::P256;
        let msg = assertion_message(&env.signatures[1], &active.pinned_keys[1], GOLDEN_CHALLENGE)?;
        let der = hex(GOLDEN_P256_SIG_HEX)?;
        let low = P256Signature::from_der(&der).map_err(|_| DsseError::BackendUnavailable)?;
        let high = P256Signature::from_scalars(low.r(), -low.s()).map_err(|_| DsseError::BackendUnavailable)?;
        assert_ne!(high, low); assert_eq!(high.normalize_s(), low);
        let mut padded = der.clone();
        padded[1] += 1; padded[3] += 1; padded.insert(4, 0);
        for (bytes, valid) in [(der, true), (high.to_der().as_bytes().to_vec(), false),
                               (low.to_bytes().to_vec(), false), (padded, false)] {
            assert_eq!(dsse_p256_verify(&key, &msg, &bytes, false)?, valid);
            assert_eq!(dsse_p256_verify(&key, &sha256(&msg), &bytes, true)?, valid);
            env.signatures[1].sig_bytes = bytes;
            assert_eq!(verify_quorum(&env, &active).map(|_| ()), valid.then_some(()).ok_or(DsseError::ThresholdUnmet));
        }
        let vk = P256VerifyingKey::from_sec1_bytes(&key).map_err(|_| DsseError::KeyNotHwAttested)?;
        let mut alias = active.pinned_keys[1].clone();
        alias.principal = "human:d".into(); alias.pubkey_bytes = vk.to_sec1_point(false).as_bytes().to_vec();
        active.pinned_keys.push(alias);
        assert_eq!(verify_quorum(&env, &active), Err(DsseError::DuplicatePrincipal));
        Ok(())
    }

    #[test]
    fn banned_schemes_require_a_left_boundary() -> Result<(), DsseError> {
        let (mut env, mut active) = fixture()?;
        for token in ["defrost", "tbls", "2FROST"] {
            env.payload_type = format!("application/vnd.csl.{token}+json"); validate_envelope(&env)?;
        }
        for token in ["frost", "csl-bls", "csl_FroStV1"] {
            env.payload_type = token.into(); assert_eq!(validate_envelope(&env), Err(DsseError::BannedThreshold));
        }
        env.payload_type = PAYLOAD_TYPE.into();
        let opaque = b64url_decode("-bls_frostAA-bls_frostAA")?;
        let pin = &mut active.pinned_keys[1];
        pin.attestation_sha256 = sha256(&opaque); pin.principal = "human:frost".into(); pin.keyid = "hardware:bls".into();
        env.signatures[1].attestation_bytes = Some(opaque); env.signatures[1].keyid = pin.keyid.clone();
        env.signatures[1].principal = pin.principal.clone(); env.policy.principals[1] = pin.principal.clone();
        active.policy = env.policy.clone();
        let challenge = b64url_encode_nopad(&sha256(&dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, &env.policy)));
        let client = String::from_utf8_lossy(CLIENT).replace(GOLDEN_CHALLENGE, &challenge);
        for (i, seed) in [0x11, 0x22, 0x33].into_iter().enumerate() {
            let sig = &mut env.signatures[i]; sig.client_data_json = Some(client.as_bytes().to_vec());
            let msg = assertion_message(sig, &active.pinned_keys[i], &challenge)?;
            sig.sig_bytes = SigningKey::from_bytes(&[seed; 32]).sign(&msg).to_bytes().to_vec();
        }
        verify_quorum(&env, &active)?;
        Ok(())
    }

    #[test]
    fn policy_and_canonical_bytes() -> Result<(), DsseError> {
        let (mut env, keys) = fixture()?;
        env.threshold_scheme = Some("fRoSt".into()); assert_eq!(verify_quorum(&env, &keys), Err(DsseError::BannedThreshold));
        env.threshold_scheme = None; env.payload_type.push_str("+BLS");
        assert_eq!(verify_quorum(&env, &keys), Err(DsseError::BannedThreshold));
        env.payload_type = PAYLOAD_TYPE.into(); env.payload_jcs.push(b' ');
        assert_eq!(validate_envelope(&env), Err(DsseError::JcsCanonicalMismatch));
        assert_eq!(verify_quorum(&env, &keys), Err(DsseError::JcsCanonicalMismatch));
        env.policy.m = 1; assert_eq!(validate_envelope(&env), Err(DsseError::ThresholdUnmet));
        env.policy.m = 2; env.policy.principals[1] = "human:a".into();
        assert_eq!(validate_envelope(&env), Err(DsseError::ThresholdUnmet));
        Ok(())
    }

    #[test]
    fn only_valid_signatures_consume_identity() -> Result<(), DsseError> {
        let (mut env, mut keys) = fixture()?;
        let mut bad = env.signatures[1].clone();
        bad.sig_bytes[8] ^= 1;
        env.signatures.insert(0, bad);
        assert!(verify_quorum(&env, &keys).is_ok());
        env.signatures.push(env.signatures[1].clone());
        assert_eq!(verify_quorum(&env, &keys), Err(DsseError::DuplicatePrincipal));
        env.signatures.pop();
        env.signatures.remove(0);
        keys.pinned_keys[1].keyid = keys.pinned_keys[0].keyid.clone();
        env.signatures[1].keyid = keys.pinned_keys[1].keyid.clone();
        assert_eq!(verify_quorum(&env, &keys), Err(DsseError::DuplicatePrincipal));
        env.signatures[1].sig_bytes.clear();
        assert_eq!(verify_quorum(&env, &keys), Err(DsseError::ThresholdUnmet));
        Ok(())
    }

    #[test]
    fn pin_and_client_binding() -> Result<(), DsseError> {
        let (env, keys) = fixture()?;
        let reject = Err(DsseError::KeyNotHwAttested);
        let mut short = keys.clone();
        short.pinned_keys.truncate(1);
        assert_eq!(verify_quorum(&env, &short), reject);
        let mut wrong = env.clone();
        wrong.signatures[0].attestation_bytes = Some(vec![0; 32]);
        assert_eq!(verify_quorum(&wrong, &keys), reject);
        for index in [0, 32] {
            let mut wrong = env.clone();
            let mut data = hex(GOLDEN_AUTH_DATA_HEX)?;
            data[index] ^= 1;
            wrong.signatures[0].authenticator_data = Some(data);
            assert_eq!(verify_quorum(&wrong, &keys), reject);
        }
        for (from, to) in [("false", "true"), ("false", "null"), ("false", "0"),
                           ("mesh.example", "other.example"), ("get", "create")] {
            let mut wrong = env.clone();
            let json = String::from_utf8_lossy(CLIENT).replace(from, to);
            wrong.signatures[0].client_data_json = Some(json.into_bytes());
            assert_eq!(verify_quorum(&wrong, &keys), reject);
        }
        let mut wrong = env;
        wrong.payload_jcs = b"{}".to_vec();
        assert_eq!(verify_quorum(&wrong, &keys), Err(DsseError::JcsCanonicalMismatch));
        Ok(())
    }

    #[test]
    fn active_policy_and_cross_policy_replay() -> Result<(), DsseError> {
        let (env, original) = fixture()?;
        let mut active = original.clone();
        active.signature_verified = false;
        assert_eq!(verify_quorum(&env, &active), Err(DsseError::ThresholdUnmet));
        for change in 0..4 {
            let mut active = original.clone();
            match change {
                0 => active.policy.m = 2, 1 => active.policy.policy_rsl_entry = "8".repeat(64),
                2 => active.policy.principals.swap(3, 4),
                _ => { active.policy.principals.pop(); active.policy.n -= 1; }
            }
            assert_eq!(verify_quorum(&env, &active), Err(DsseError::ThresholdUnmet));
            let mut replay = env.clone(); replay.policy = active.policy.clone();
            assert_eq!(verify_quorum(&replay, &active), Err(DsseError::JcsCanonicalMismatch));
        }
        Ok(())
    }

    #[test]
    fn validate_unused_pins_and_wire_bounds() -> Result<(), DsseError> {
        let (mut env, mut active) = fixture()?;
        let reject = Err(DsseError::KeyNotHwAttested);
        let mut pin = active.pinned_keys[0].clone();
        active.pinned_keys.push(pin.clone());
        assert_eq!(verify_quorum(&env, &active), reject);
        pin.principal = "human:d".into(); active.pinned_keys[3] = pin.clone();
        assert_eq!(verify_quorum(&env, &active), Err(DsseError::DuplicatePrincipal));
        pin.pubkey_bytes.pop(); active.pinned_keys[3] = pin;
        assert_eq!(verify_quorum(&env, &active), reject);
        active.pinned_keys.pop();
        let mut malformed = env.signatures[0].clone(); malformed.sig_bytes.pop();
        env.signatures.push(malformed);
        assert_eq!(verify_quorum(&env, &active), Err(DsseError::ThresholdUnmet));
        env.signatures.pop();
        for n in [17, 0] {
            let mut bad = env.clone(); bad.signatures.resize(n, env.signatures[0].clone());
            assert_eq!(validate_envelope(&bad), Err(DsseError::ThresholdUnmet));
        }
        for value in ["", "human:X", "human:", "human:a/b"] {
            let mut bad = env.clone(); bad.policy.principals[0] = value.into();
            assert!(validate_envelope(&bad).is_err());
        }
        for value in [String::new(), "A".repeat(64), "7".repeat(63)] {
            let mut bad = env.clone(); bad.policy.policy_rsl_entry = value;
            assert!(validate_envelope(&bad).is_err());
        }
        for value in [String::new(), "key-001".into(), "a".repeat(129)] {
            let mut bad = env.clone(); bad.signatures[0].keyid.clone_from(&value);
            assert_eq!(verify_quorum(&bad, &active), reject);
            if value.len() != 7 {
                bad = env.clone(); bad.payload_type = value;
                assert_eq!(validate_envelope(&bad), Err(DsseError::JcsCanonicalMismatch));
            }
        }
        let mut utf8_ok = env.clone(); utf8_ok.payload_type = "\u{e9}".repeat(65);
        validate_envelope(&utf8_ok)?;
        let mut short_auth = env.clone(); short_auth.signatures[0].authenticator_data = Some(vec![0; 36]);
        assert_eq!(validate_envelope(&short_auth), Err(DsseError::KeyNotHwAttested));
        let mut torsion = active.pinned_keys[0].clone();
        torsion.principal = "human:d".into(); torsion.keyid = "hardware:human:d".into(); torsion.pubkey_bytes = vec![0; 32];
        active.pinned_keys.push(torsion);
        assert_eq!(verify_quorum(&env, &active), reject);
        Ok(())
    }

    #[test]
    fn direct_hardware_signatures() -> Result<(), DsseError> {
        let (mut env, mut active) = fixture()?;
        let pae = dsse_policy_pae(PAYLOAD_TYPE, PAYLOAD, &env.policy);
        for (sig, seed) in env.signatures.iter_mut().zip([0x11, 0x22, 0x33]) {
            sig.sig_bytes = SigningKey::from_bytes(&[seed; 32]).sign(&pae).to_bytes().to_vec();
            sig.authenticator_data = None; sig.client_data_json = None;
        }
        active.pinned_keys[1].alg = SigAlg::P256; active.pinned_keys[1].pubkey_bytes = hex(GOLDEN_P256_SEC1_HEX)?;
        env.signatures[1].alg = SigAlg::P256; env.signatures[1].sig_bytes = hex(GOLDEN_P256_PAE_SIG_HEX)?;
        for kind in [AuthenticatorKind::Piv, AuthenticatorKind::AppleSe, AuthenticatorKind::AndroidStrongbox] {
            for sig in &mut env.signatures { sig.authenticator = kind; }
            let mut direct = active.clone();
            assert_eq!(verify_quorum(&env, &direct), Err(DsseError::KeyNotHwAttested));
            for pin in &mut direct.pinned_keys { pin.authenticator = kind; }
            verify_quorum(&env, &direct)?;
            direct.policy.m = 2;
            let mut replay = env.clone(); replay.policy = direct.policy.clone();
            assert_eq!(verify_quorum(&replay, &direct), Err(DsseError::ThresholdUnmet));
        }
        Ok(())
    }
}
