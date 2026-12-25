//! Verification only. Wire-policy refusals have stable codes. Well-sized,
//! policy-compliant inputs that fail the signature equation return false.

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use std::cmp::Ordering;

pub const ED25519_KEY_BYTES: usize = 32;
pub const ED25519_SIG_BYTES: usize = 64;
pub const MLDSA65_KEY_BYTES: usize = 1952;
pub const MLDSA65_SIG_BYTES: usize = 3309;
pub const MAX_CONTEXT_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SigError {
    Len,
    SNoncanonical,
    SmallOrder,
    CtxLen,
    InvalidKey,
}

impl SigError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Len => "E_SIG_LEN",
            Self::SNoncanonical => "E_SIG_S_NONCANONICAL",
            Self::SmallOrder => "E_SIG_SMALL_ORDER",
            Self::CtxLen => "E_SIG_CTX_LEN",
            Self::InvalidKey => "E_SIG_INVALID_KEY",
        }
    }
}

type Encoding = [u8; ED25519_KEY_BYTES];

// Little-endian constants from the strict preflight in signing.py.
const L: Encoding = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];
const P: Encoding = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
const Y8: Encoding = [
    0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
    0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
];
const P_MINUS_Y8: Encoding = [
    0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
    0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
];
const ONE: Encoding = {
    let mut value = [0; 32];
    value[0] = 1;
    value
};
const P_MINUS_ONE: Encoding = {
    let mut value = P;
    value[0] -= 1;
    value
};
const SMALL_ORDER_Y: [Encoding; 5] = [[0; 32], ONE, P_MINUS_ONE, Y8, P_MINUS_Y8];

fn below(value: &Encoding, exclusive: &Encoding) -> bool {
    value.iter().rev().cmp(exclusive.iter().rev()) == Ordering::Less
}

fn check_y(encoded: &Encoding) -> Result<(), SigError> {
    let mut y = *encoded;
    y[31] &= 0x7f;
    if !below(&y, &P) || SMALL_ORDER_Y.contains(&y) {
        return Err(SigError::SmallOrder);
    }
    Ok(())
}

fn on_curve(encoded: &Encoding) -> Result<bool, SigError> {
    match CompressedEdwardsY(*encoded).decompress() {
        None => Ok(false),
        Some(point) if point.is_small_order() => Err(SigError::SmallOrder),
        Some(_) => Ok(true),
    }
}

struct EdParts<'a> {
    key: &'a Encoding,
    r: &'a Encoding,
    signature: &'a [u8; ED25519_SIG_BYTES],
}

impl<'a> EdParts<'a> {
    fn parse(pubkey: &'a [u8], sig: &'a [u8]) -> Result<Self, SigError> {
        let key: &Encoding = pubkey.try_into().map_err(|_| SigError::Len)?;
        let signature: &[u8; ED25519_SIG_BYTES] = sig.try_into().map_err(|_| SigError::Len)?;
        let (r, s) = signature.split_at(ED25519_KEY_BYTES);
        let scalar: &Encoding = s.try_into().map_err(|_| SigError::Len)?;
        if !below(scalar, &L) {
            return Err(SigError::SNoncanonical);
        }
        let r: &Encoding = r.try_into().map_err(|_| SigError::Len)?;
        // Check both encodings before an off-curve result can short-circuit.
        check_y(key)?;
        check_y(r)?;
        Ok(Self { key, r, signature })
    }
}

/// The same encoding predicate as the Python preflight. Passing it is
/// necessary but never sufficient to accept a signature.
pub fn check_ed25519_encoding(pubkey: &[u8], sig: &[u8]) -> Result<(), SigError> {
    EdParts::parse(pubkey, sig).map(|_| ())
}

/// A checked public key can be shared between verification calls without a
/// mutable process-wide cache. Each signature still passes the full preflight.
pub struct Ed25519Verifier {
    vk: EdKey,
}

impl Ed25519Verifier {
    pub fn new(pubkey: &[u8]) -> Result<Option<Self>, SigError> {
        let key: &Encoding = pubkey.try_into().map_err(|_| SigError::Len)?;
        check_y(key)?;
        Self::from_canonical(key)
    }

    fn from_canonical(key: &Encoding) -> Result<Option<Self>, SigError> {
        if !on_curve(key)? {
            return Ok(None);
        }
        Ok(EdKey::from_bytes(key).ok().map(|vk| Self { vk }))
    }

    fn verify_parts(&self, msg: &[u8], parts: &EdParts<'_>) -> Result<bool, SigError> {
        if !on_curve(parts.r)? {
            return Ok(false);
        }
        let signature = EdSignature::from_bytes(parts.signature);
        Ok(self.vk.verify_strict(msg, &signature).is_ok())
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<bool, SigError> {
        let parts = EdParts::parse(self.vk.as_bytes(), sig)?;
        self.verify_parts(msg, &parts)
    }
}

pub fn verify_ed25519_strict(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, SigError> {
    let parts = EdParts::parse(pubkey, sig)?;
    let Some(verifier) = Ed25519Verifier::from_canonical(parts.key)? else {
        return Ok(false);
    };
    verifier.verify_parts(msg, &parts)
}

fn check_context(ctx: &[u8]) -> Result<(), SigError> {
    if ctx.len() > MAX_CONTEXT_BYTES {
        return Err(SigError::CtxLen);
    }
    Ok(())
}

/// Keep expanded public-key material local to the verifier instance. Callers
/// checking more than one signature for a manifest can reuse the expansion.
pub struct MlDsa65Verifier {
    vk: VerifyingKey<MlDsa65>,
}

impl MlDsa65Verifier {
    pub fn new(pubkey: &[u8]) -> Result<Self, SigError> {
        if pubkey.len() != MLDSA65_KEY_BYTES {
            return Err(SigError::Len);
        }
        let enc_vk =
            EncodedVerifyingKey::<MlDsa65>::try_from(pubkey).map_err(|_| SigError::InvalidKey)?;
        let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
        Ok(Self { vk })
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<bool, SigError> {
        check_context(ctx)?;
        let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig).map_err(|_| SigError::Len)?;
        let Some(decoded_sig) = Signature::<MlDsa65>::decode(&enc_sig) else {
            return Ok(false);
        };
        Ok(self.vk.verify_with_context(msg, ctx, &decoded_sig))
    }
}

pub fn verify_mldsa65(pubkey: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<bool, SigError> {
    check_context(ctx)?;
    if pubkey.len() != MLDSA65_KEY_BYTES || sig.len() != MLDSA65_SIG_BYTES {
        return Err(SigError::Len);
    }
    MlDsa65Verifier::new(pubkey)?.verify(msg, sig, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Encoding = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    const SIG: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
        0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
        0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
        0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b,
    ];

    #[test]
    fn reusable_verifier() -> Result<(), SigError> {
        let key = Ed25519Verifier::new(&KEY)?.ok_or(SigError::InvalidKey)?;
        assert!(key.verify(b"", &SIG)?);
        assert!(!key.verify(b"changed", &SIG)?);
        let mut sig = SIG;
        sig[..32].copy_from_slice(&ONE);
        assert_eq!(key.verify(b"", &sig), Err(SigError::SmallOrder));
        assert!(Ed25519Verifier::new(&ONE).is_err());
        Ok(())
    }

    #[test]
    fn rfc8032_empty_message() {
        assert_eq!(verify_ed25519_strict(&KEY, b"", &SIG), Ok(true));
        assert_eq!(verify_ed25519_strict(&KEY, b"x", &SIG), Ok(false));
        assert_eq!(
            verify_ed25519_strict(&KEY[..31], b"", &SIG),
            Err(SigError::Len)
        );
        let mut sig = SIG;
        sig[32..].copy_from_slice(&L);
        assert_eq!(
            verify_ed25519_strict(&ONE, b"", &sig),
            Err(SigError::SNoncanonical)
        );
        sig[32] -= 1;
        assert!(check_ed25519_encoding(&KEY, &sig).is_ok());
    }

    #[test]
    fn canonical_y_and_torsion() {
        for mut y in SMALL_ORDER_Y.into_iter().chain([P]) {
            for sign in [0, 128] {
                y[31] |= sign;
                let mut sig = SIG;
                sig[..32].copy_from_slice(&y);
                assert_eq!(
                    verify_ed25519_strict(&KEY, b"", &sig),
                    Err(SigError::SmallOrder)
                );
                assert_eq!(
                    verify_ed25519_strict(&y, b"", &SIG),
                    Err(SigError::SmallOrder)
                );
            }
        }
        let mut off_curve = [0; 32];
        off_curve[0] = 2;
        assert!(CompressedEdwardsY(off_curve).decompress().is_none());
        assert_eq!(verify_ed25519_strict(&off_curve, b"", &SIG), Ok(false));
    }

    #[test]
    fn fips204_negative_self_test() {
        let key = [0; MLDSA65_KEY_BYTES];
        let sig = [0; MLDSA65_SIG_BYTES];
        assert_eq!(verify_mldsa65(&key, b"", &sig, &[]), Ok(false));
        assert_eq!(verify_mldsa65(&key, b"", &sig, &[0; 255]), Ok(false));
        assert_eq!(
            verify_mldsa65(&key, b"", &sig, &[0; 256]),
            Err(SigError::CtxLen)
        );
        assert_eq!(
            verify_mldsa65(&key, b"", &sig[1..], &[]),
            Err(SigError::Len)
        );
    }
}
