//! Verification only. Wire-policy refusals have stable codes. Well-sized,
//! policy-compliant inputs that fail the signature equation return false.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use std::{cmp::Ordering, io::{Cursor, Write}};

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
    // Compare public encodings starting with the most significant limb.
    for offset in [24, 16, 8, 0] {
        let limb = |x: &Encoding| u64::from_le_bytes(std::array::from_fn(|i| x[offset + i]));
        match limb(value).cmp(&limb(exclusive)) {
            Ordering::Less => return true,
            Ordering::Greater => return false,
            Ordering::Equal => {}
        }
    }
    false
}

fn check_y(encoded: &Encoding) -> Result<(), SigError> {
    let mut y = *encoded;
    y[31] &= 0x7f;
    if !below(&y, &P) || SMALL_ORDER_Y.contains(&y) {
        return Err(SigError::SmallOrder);
    }
    Ok(())
}

fn checked_signature(sig: &[u8], key: Option<&Encoding>) -> Result<EdSignature, SigError> {
    let bytes: &[u8; ED25519_SIG_BYTES] = sig.try_into().map_err(|_| SigError::Len)?;
    let (r, s) = bytes.split_at(ED25519_KEY_BYTES);
    if !below(s.try_into().map_err(|_| SigError::Len)?, &L) {
        return Err(SigError::SNoncanonical);
    }
    // Wire errors precede any off-curve verdict. A reusable verifier has
    // already checked the key. The five y values cover both signs of E[8].
    if let Some(key) = key {
        check_y(key)?;
    }
    check_y(r.try_into().map_err(|_| SigError::Len)?)?;
    Ok(EdSignature::from_bytes(bytes))
}

fn preflight<'a>(pubkey: &'a [u8], sig: &[u8]) -> Result<(&'a Encoding, EdSignature), SigError> {
    let key = pubkey.try_into().map_err(|_| SigError::Len)?;
    Ok((key, checked_signature(sig, Some(key))?))
}

/// The same encoding predicate as the Python preflight. Passing it is
/// necessary but never sufficient to accept a signature.
pub fn check_ed25519_encoding(pubkey: &[u8], sig: &[u8]) -> Result<(), SigError> {
    preflight(pubkey, sig).map(|_| ())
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
        match EdKey::from_bytes(key) {
            Err(_) => Ok(None),
            Ok(vk) if vk.is_weak() => Err(SigError::SmallOrder),
            Ok(vk) => Ok(Some(Self { vk })),
        }
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<bool, SigError> {
        let signature = checked_signature(sig, None)?;
        // Dalek decompresses R and checks both points in verify_strict.
        Ok(self.vk.verify_strict(msg, &signature).is_ok())
    }
}

pub fn verify_ed25519_strict(pubkey: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, SigError> {
    let (key, signature) = preflight(pubkey, sig)?;
    let Some(verifier) = Ed25519Verifier::from_canonical(key)? else {
        return Ok(false);
    };
    Ok(verifier.vk.verify_strict(msg, &signature).is_ok())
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
        self.verify_checked_context(msg, sig, ctx)
    }

    fn verify_checked_context(&self, msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<bool, SigError> {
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
    MlDsa65Verifier::new(pubkey)?.verify_checked_context(msg, sig, ctx)
}

// The public DSSE hash is one-shot. For the ordered list we need its
// FIPS 180-4 section 6.2 compression step on successive 64-byte blocks.
// sha2 is transitive only and dsse_multisig::compress is private.
fn seal_block(state: &mut [u32; 8], block: &[u8]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for (x, b) in w.iter_mut().zip(block.chunks_exact(4)) { *x = u32::from_be_bytes([b[0], b[1], b[2], b[3]]); }
    for i in 16..64 {
        let (x, y) = (w[i - 15], w[i - 2]);
        let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
        let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, word) in K.into_iter().zip(w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let t1 = h.wrapping_add(s1).wrapping_add((e & f) ^ (!e & g)).wrapping_add(k).wrapping_add(word);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
        [a, b, c, d, e, f, g, h] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    for (dst, word) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) { *dst = dst.wrapping_add(word); }
}

// Accept only the compact grammar. Any miss goes back to the Python parser
// for either a precise error or a valid nonstandard signature representation.
fn compact_frame(line: &[u8]) -> Option<()> {
    let row = std::str::from_utf8(line).ok()?.strip_prefix(r#"{"payload":""#)?.strip_suffix("]}\n")?;
    let (field, rest) = row.split_once('"')?;
    let signatures = rest.strip_prefix(r#","payloadType":"application/vnd.in-toto+json","signatures":["#)?;
    let digits = field.trim_end_matches('=');
    if field.is_empty() || field.len() % 4 != 0 || field.len() - digits.len() > 2 { return None; }
    const BASE64: [u8; 256] = {
        let (mut table, mut i) = ([255; 256], 0);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        while i < 64 { table[alphabet[i] as usize] = i as u8; i += 1; }
        table
    };
    // Pad the final group with zero sextets. The unused bytes must be zero.
    let mut window = 0u64;
    for q in digits.as_bytes().chunks(4) {
        let [a, b, c, d] = std::array::from_fn(|i| q.get(i).map_or(0, |&ch| BASE64[ch as usize]));
        if (a | b | c | d) > 63 { return None; }
        let raw = [a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d];
        if raw[q.len() - 1..].iter().any(|&v| v != 0) { return None; }
        for &byte in &raw[..q.len() - 1] {
            window = (window << 8 | u64::from(byte)) & 0xffff_ffff_ffff;
            if byte == 0 || window == u64::from_be_bytes(*b"\0\0\\u0000") { return None; }
        }
    }
    if signatures.is_empty() { return Some(()); }
    // Bound both scratch space and pairwise comparisons. Larger sets use
    // the Python set check, as in the compact-only dispatch reference.
    let mut ids = [""; 64];
    for (i, item) in signatures.strip_prefix('{')?.strip_suffix('}')?.split("},{").enumerate() {
        let (id, sig) = item.strip_prefix(r#""keyid":""#)?.strip_suffix("==\"")?.split_once(r#"","sig":""#)?;
        if id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || b":._-".contains(&c))
            || ids.get(..i)?.contains(&id) { return None; }
        *ids.get_mut(i)? = id;
        if sig.len() != 86 || !b"AQgw".contains(&sig.as_bytes()[85])
            || sig.bytes().any(|c| BASE64[c as usize] > 63) { return None; }
    }
    Some(())
}

type Seal = (u64, Option<[u8; 32]>, Option<[u8; 32]>, [u8; 32]);

/// The sorted JSON prefix commits to both endpoints and the count. Count
/// delimiters first, then validate and hash the frames once, including LF.
pub fn seal_dsse_jsonl(data: &[u8]) -> Result<Option<Seal>, SigError> {
    use crate::dsse_multisig::sha256;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hex = |hash: [u8; 32]| hash.map(|b| [HEX[(b >> 4) as usize], HEX[(b & 15) as usize]]);
    let mut lines = data.split_inclusive(|&c| c == b'\n');
    let Some(head) = lines.next() else {
        let empty = br#"{"first_digest":null,"last_digest":null,"line_count":0,"ordered_line_digests":[]}"#;
        return Ok(Some((0, None, None, sha256(empty))));
    };
    let count = data.iter().filter(|&&c| c == b'\n').count() as u64;
    let first = sha256(head); let last = lines.clone().next_back().map_or(first, sha256);
    let mut state = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let (mut block, mut len, mut header) = ([0; 64], 0usize, Cursor::new([0; 64]));
    let mut feed = |bytes: &[u8]| {
        for &byte in bytes {
            block[len % 64] = byte; len += 1;
            if len % 64 == 0 { seal_block(&mut state, &block); }
        }
        len
    };
    write!(header, r#"","line_count":{count},"ordered_line_digests":["#).map_err(|_| SigError::Len)?;
    feed(br#"{"first_digest":""#); feed(hex(first).as_flattened());
    feed(br#"","last_digest":""#); feed(hex(last).as_flattened());
    feed(&header.get_ref()[..header.position() as usize]);
    for (i, line) in std::iter::once(head).chain(lines).enumerate() {
        if compact_frame(line).is_none() { return Ok(None); }
        let digest = if i == 0 { first } else if i as u64 + 1 == count { last } else { sha256(line) };
        feed(if i == 0 { b"\"" } else { b"\",\"" });
        feed(hex(digest).as_flattened());
    }
    // Append the marker and enough zeroes to leave eight bytes for the bit length.
    let size = feed(b"\"]}\x80") - 1;
    feed(&[0; 64][..(55 + 64 - size % 64) % 64]);
    feed(&(size as u64).wrapping_mul(8).to_be_bytes());
    Ok(Some((count, Some(first), Some(last), std::array::from_fn(|i| state[i / 4].to_be_bytes()[i % 4]))))
}

#[cfg(test)]
mod seal_tests {
    use super::*;
    use crate::dsse_multisig::sha256;

    const FIRST: &[u8] = b"{\"payload\":\"e30=\",\"payloadType\":\"application/vnd.in-toto+json\",\"signatures\":[]}\n";
    const LAST: &[u8] = b"{\"payload\":\"YQ==\",\"payloadType\":\"application/vnd.in-toto+json\",\"signatures\":[]}\n";

    #[test]
    fn ordered_seals_include_lf() -> Result<(), SigError> {
        let both = [FIRST, LAST].concat();
        for (input, expected) in [
            (&[][..], "6eca952bb80baf8ce22677f4df7aac2c76b02cd15b159b3c102d8aa7effe8208"),
            (FIRST, "f23ff78a2b864e9dc1934780ebb66cf28a39f27e05cb7c11e7d581289311cc59"),
            (&both, "9b6912ab941faed998c64abb431565cb9a3dbc3f66df9a567185c9499ea3805e"),
        ] {
            let (count, first, last, seal) = seal_dsse_jsonl(input)?.ok_or(SigError::Len)?;
            let mut rows = input.split_inclusive(|&c| c == b'\n');
            assert_eq!(count, rows.clone().count() as u64);
            assert_eq!(first, rows.clone().next().map(sha256));
            assert_eq!(last, rows.next_back().map(sha256));
            assert_eq!(seal.map(|b| format!("{b:02x}")).concat(), expected);
        }
        Ok(())
    }

    #[test]
    fn seal_padding_at_every_block_offset() -> Result<(), SigError> {
        let mut rows = Vec::new();
        let mut hashes = Vec::new();
        for count in 1..=163 {
            let line = if count % 3 == 1 { FIRST } else { LAST };
            rows.extend_from_slice(line);
            hashes.push(sha256(line).map(|b| format!("{b:02x}")).concat());
            if count >= 100 {
                let reference = serde_json::json!({
                    "first_digest": hashes.first(), "last_digest": hashes.last(),
                    "line_count": count, "ordered_line_digests": hashes,
                });
                let (_, _, _, seal) = seal_dsse_jsonl(&rows)?.ok_or(SigError::Len)?;
                assert_eq!(seal, sha256(reference.to_string().as_bytes()), "count {count}");
            }
        }
        Ok(())
    }

    #[test]
    fn compact_frames_only() -> Result<(), SigError> {
        let frame = |field: &str, signatures: &str| format!(
            "{{\"payload\":\"{field}\",\"payloadType\":\"application/vnd.in-toto+json\",\"signatures\":[{signatures}]}}\n"
        );
        let sig = |key: &str| format!("{{\"keyid\":\"{key}\",\"sig\":\"{}==\"}}", "A".repeat(86));
        let pair = format!("{},{}", sig("a"), sig("agent:B-0._"));
        assert!(seal_dsse_jsonl(frame("YWJj", &pair).as_bytes())?.is_some());
        for payload in ["", "YQ", "YR==", "e31=", "AA==", "XHUwMDAw", "YVx1MDAwMA==", "YQ=A"] {
            assert!(seal_dsse_jsonl(frame(payload, "").as_bytes())?.is_none());
        }
        for other in [format!("{pair},{}", sig("a")), sig("has space"), sig("a").replace("AA==", "AB=="),
                      r#"{"keyid":"a","sig":"YQ=="}"#.to_owned(), format!("{pair},")] {
            assert!(seal_dsse_jsonl(frame("e30=", &other).as_bytes())?.is_none());
        }
        for bad in [&FIRST[..FIRST.len() - 1], b"\r\n", b"\n", b"\0\n"] {
            assert!(seal_dsse_jsonl(bad)?.is_none());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{constants::EIGHT_TORSION, edwards::CompressedEdwardsY};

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

    #[test]
    fn noncanonical_y_above_prime() {
        let mut above = P;
        above[0] += 1;
        let mut max = [0xff; 32];
        max[31] = 0x7f;
        for mut y in [above, max] {
            for sign in [0, 128] {
                y[31] |= sign;
                let mut sig = SIG;
                sig[..32].copy_from_slice(&y);
                assert!(matches!(Ed25519Verifier::new(&y), Err(SigError::SmallOrder)));
                assert_eq!(check_ed25519_encoding(&KEY, &sig), Err(SigError::SmallOrder));
                assert_eq!(verify_ed25519_strict(&KEY, b"", &sig), Err(SigError::SmallOrder));
                assert_eq!(verify_ed25519_strict(&y, b"", &SIG), Err(SigError::SmallOrder));
            }
        }
    }

    #[test]
    fn rfc8032_one_byte_message() -> Result<(), SigError> {
        let key = [
            0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
            0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
        ];
        let sig = [
            0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8, 0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
            0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f, 0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
            0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e, 0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
            0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee, 0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00,
        ];
        let prepared = Ed25519Verifier::new(&key)?.ok_or(SigError::InvalidKey)?;
        for (msg, valid) in [(b"r", true), (b"s", false)] {
            assert_eq!(prepared.verify(msg, &sig), Ok(valid));
            assert_eq!(verify_ed25519_strict(&key, msg, &sig), Ok(valid));
        }
        Ok(())
    }

    #[test]
    fn all_torsion_encodings_are_wire_errors() -> Result<(), SigError> {
        let prepared = Ed25519Verifier::new(&KEY)?.ok_or(SigError::InvalidKey)?;
        for point in EIGHT_TORSION {
            let encoded = point.compress().to_bytes();
            let mut sig = SIG;
            sig[..32].copy_from_slice(&encoded);
            assert!(matches!(Ed25519Verifier::new(&encoded), Err(SigError::SmallOrder)));
            assert_eq!(check_ed25519_encoding(&encoded, &SIG), Err(SigError::SmallOrder));
            assert_eq!(verify_ed25519_strict(&encoded, b"", &SIG), Err(SigError::SmallOrder));
            assert_eq!(check_ed25519_encoding(&KEY, &sig), Err(SigError::SmallOrder));
            assert_eq!(verify_ed25519_strict(&KEY, b"", &sig), Err(SigError::SmallOrder));
            assert_eq!(prepared.verify(b"", &sig), Err(SigError::SmallOrder));
        }
        Ok(())
    }

    #[test]
    fn off_curve_and_scalar_precedence() -> Result<(), SigError> {
        let prepared = Ed25519Verifier::new(&KEY)?.ok_or(SigError::InvalidKey)?;
        let mut off = [0; 32];
        off[0] = 2;
        assert!(Ed25519Verifier::new(&off)?.is_none());
        let mut sig = SIG;
        sig[..32].copy_from_slice(&off);
        check_ed25519_encoding(&KEY, &sig)?;
        assert_eq!(prepared.verify(b"", &sig), Ok(false));
        assert_eq!(verify_ed25519_strict(&KEY, b"", &sig), Ok(false));
        sig[..32].copy_from_slice(&ONE);
        assert_eq!(verify_ed25519_strict(&off, b"", &sig), Err(SigError::SmallOrder));
        for scalar in [L, [0xff; 32]] {
            sig[32..].copy_from_slice(&scalar);
            assert_eq!(prepared.verify(b"", &sig), Err(SigError::SNoncanonical));
            assert_eq!(verify_ed25519_strict(&ONE, b"", &sig), Err(SigError::SNoncanonical));
            assert_eq!(verify_ed25519_strict(&KEY[..31], b"", &sig), Err(SigError::Len));
            assert_eq!(prepared.verify(b"", &sig[..63]), Err(SigError::Len));
        }
        sig = SIG;
        sig[32..].copy_from_slice(&L);
        sig[32] -= 1;
        check_ed25519_encoding(&KEY, &sig)?;
        assert_eq!(prepared.verify(b"", &sig), Ok(false));
        assert_eq!(verify_ed25519_strict(&KEY, b"", &sig), Ok(false));
        Ok(())
    }

    #[test]
    fn limb_order_matches_reversed_bytes() {
        for bound in [L, P] {
            assert!(!below(&bound, &bound));
            for i in 0..32 {
                for byte in [0, 1, 127, 128, 255] {
                    let mut value = bound;
                    value[i] = byte;
                    value[..i].fill(if byte < bound[i] { 255 } else { 0 });
                    assert_eq!(below(&value, &bound), value.iter().rev().lt(bound.iter().rev()));
                }
            }
        }
    }

    #[test]
    fn mldsa_context_before_lengths_before_decoding() -> Result<(), SigError> {
        let key = [0; MLDSA65_KEY_BYTES];
        let malformed = [0xff; MLDSA65_SIG_BYTES];
        let prepared = MlDsa65Verifier::new(&key)?;
        assert_eq!(verify_mldsa65(&[], b"", &[], &[0; 256]), Err(SigError::CtxLen));
        assert_eq!(verify_mldsa65(&key[1..], b"", &malformed, &[]), Err(SigError::Len));
        for size in [0, MLDSA65_SIG_BYTES - 1, MLDSA65_SIG_BYTES + 1] {
            let sig = vec![0; size];
            for (ctx, error) in [(vec![0; 255], SigError::Len), (vec![0; 256], SigError::CtxLen)] {
                assert_eq!(prepared.verify(b"", &sig, &ctx), Err(error));
                assert_eq!(verify_mldsa65(&key, b"", &sig, &ctx), Err(error));
            }
        }
        assert_eq!(prepared.verify(b"msg", &malformed, &[0; 255]), Ok(false));
        assert_eq!(verify_mldsa65(&key, b"msg", &malformed, &[0; 255]), Ok(false));
        Ok(())
    }
}
