#![no_main]

use csl_crypto_jcs::ed25519_strict::{
    check_ed25519_encoding, verify_ed25519_strict, verify_mldsa65, MlDsa65Verifier, SigError,
    MLDSA65_KEY_BYTES, MLDSA65_SIG_BYTES,
};
use libfuzzer_sys::fuzz_target;

const KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const SIG: [u8; 64] = [
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
    0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
];

fn edwards(data: &[u8]) {
    let key_end = data.len().min(32);
    let sig_end = data.len().min(96);
    let key = &data[..key_end];
    let sig = &data[key_end..sig_end];
    let msg = &data[sig_end..];
    let verdict = verify_ed25519_strict(key, msg, sig);
    if let Err(e) = check_ed25519_encoding(key, sig) {
        assert_eq!(verdict, Err(e));
    }
    if sig.len() != 64 {
        assert_eq!(verdict, Err(SigError::Len));
    } else {
        let mut high = [0; 64];
        high.copy_from_slice(sig);
        high[63] |= 0x80;
        assert_eq!(
            verify_ed25519_strict(key, msg, &high),
            Err(SigError::SNoncanonical)
        );
    }

    // Start from an accepted encoding even for short fuzzer inputs.
    let mut changed = SIG;
    for (b, mask) in changed.iter_mut().zip(data) {
        *b ^= mask;
    }
    let result = verify_ed25519_strict(&KEY, b"", &changed);
    if changed == SIG {
        assert_eq!(result, Ok(true));
    } else if let Err(error) = check_ed25519_encoding(&KEY, &changed) {
        assert_eq!(result, Err(error));
    }
}

fn lattice(data: &[u8]) {
    let mut key = [0; MLDSA65_KEY_BYTES];
    let mut sig = [0; MLDSA65_SIG_BYTES];
    let key_len = data.len().min(key.len());
    key[..key_len].copy_from_slice(&data[..key_len]);
    let rest = &data[key_len..];
    let n = rest.len().min(sig.len());
    sig[..n].copy_from_slice(&rest[..n]);
    let msg = &rest[n..];
    let ctx = &data[..data.len().min(255)];
    let verdict = verify_mldsa65(&key, msg, &sig, ctx);
    if let Ok(prepared) = MlDsa65Verifier::new(&key) {
        assert_eq!(prepared.verify(msg, &sig, ctx), verdict);
    }
    assert_eq!(
        verify_mldsa65(&key, msg, &sig[..n.min(sig.len() - 1)], ctx),
        Err(SigError::Len)
    );
    assert_eq!(
        verify_mldsa65(&key, msg, &sig, &[0; 256]),
        Err(SigError::CtxLen)
    );
}

fuzz_target!(|data: &[u8]| {
    edwards(data);
    let mut identity = [0; 32];
    identity[0] = 1;
    identity[31] = data.first().copied().unwrap_or_default() & 0x80;
    assert_eq!(
        verify_ed25519_strict(&identity, data, &SIG),
        Err(SigError::SmallOrder)
    );
    assert_eq!(verify_ed25519_strict(&KEY, data, &SIG), Ok(data.is_empty()));
    lattice(data);
});
