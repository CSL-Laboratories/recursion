//! Signature verification, digests and deterministic encodings.

pub mod bao_iblt;
pub mod blake3_crc32c;
pub mod cbor;
pub mod dsse_multisig;
pub mod ed25519_strict;
pub mod jcs;
pub mod tbw1_frame;
pub mod wal_sha256;

pub use bao_iblt::{BaoIbltError, IbltCell, IbltDiff, IbltSketch};
pub use blake3_crc32c::{
    blake3_hash, compute_record_tag, crc32c_masked, crc32c_raw, derive_mac_key, mask_crc32c,
    record_crc32c, unmask_crc32c, verify_record_integrity, verify_record_tag, HashError,
    MAC_CONTEXT,
};
pub use cbor::{encode_cbor, CborError};
pub use dsse_multisig::{verify_quorum, ActivePolicy, DsseEnvelope, DsseError, QuorumReceipt};
pub use ed25519_strict::{
    verify_ed25519_strict, verify_mldsa65, Ed25519Verifier, MlDsa65Verifier, SigError,
};
pub use jcs::{
    canonicalize_value, cmp_utf16_be, parse_strict, validate_decimal_u64_id_field, JcsError,
    JcsProfile, JcsValue, MAX_SAFE_INT,
};
pub use tbw1_frame::{crc32_ieee, tbw1_validate_canonical, Tbw1Error, Tbw1Meta};
pub use wal_sha256::{sha256_bytes, vfs_tree_digest, wal_scan_frames, WalHashError, WalScanResult};

pub const DEFAULT_MAX_BYTES: usize = 262_144;
pub const DEFAULT_MAX_DEPTH: usize = 64;

/// The independent Serde encoder is exposed for differential checks on
/// already validated values. Protocol input always goes through parse_strict.
pub fn serde_jcs_bytes(value: &JcsValue) -> Result<Vec<u8>, serde_json::Error> {
    serde_jcs::to_vec(value)
}

impl serde::Serialize for JcsValue {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => s.serialize_unit(),
            Self::Bool(v) => s.serialize_bool(*v),
            Self::Int(v) => s.serialize_i64(*v),
            Self::Float(v) => s.serialize_f64(*v),
            Self::Str(v) => s.serialize_str(v),
            Self::Array(v) => s.collect_seq(v),
            Self::Object(v) => s.collect_map(v.iter().map(|(k, v)| (k, v))),
        }
    }
}
