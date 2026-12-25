//! PK-03. Exact output length, caller limit and expansion bound.

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(2)]
pub fn lz4_preflight_bounds_and_ratio_clamp() {
    use csl_ffi_kani::lz4_bounded::Lz4Error;

    let n: usize = kani::any();
    kani::assume(n <= 24);
    let exp: usize = kani::any();
    kani::assume(exp <= 64);
    let max_out: usize = kani::any();
    kani::assume(max_out <= 64);
    let src: [u8; 24] = kani::any();
    let mut out = [0u8; 64];

    let over_bound = exp > max_out;
    let over_ratio = !over_bound && exp > 255usize.saturating_mul(n).saturating_add(16);
    kani::assume(over_bound || over_ratio);
    let r = csl_ffi_kani::lz4_bounded::decompress_into(&src[..n], &mut out, exp, max_out);
    if over_bound {
        assert_eq!(r, Err(Lz4Error::Bound));
    }
    if over_ratio {
        assert_eq!(r, Err(Lz4Error::Ratio));
    }
    kani::cover!(r == Err(Lz4Error::Bound), "bound limit rejected");
    kani::cover!(r == Err(Lz4Error::Ratio), "ratio clamp rejected");
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
pub fn lz4_match_copy_expansion_bounded() {
    use csl_ffi_kani::lz4_bounded::Lz4Error;

    let lit: u8 = kani::any();
    let tail_lit: u8 = kani::any();
    let offset: u8 = kani::any();
    kani::assume(offset <= 2);
    let exp: usize = kani::any();
    kani::assume(exp <= 8);
    let max_out: usize = kani::any();
    kani::assume(max_out <= 8);

    // At offset one, the five-byte match repeats the first literal before the tail.
    let src = [0x11u8, lit, offset, 0x00, 0x10, tail_lit];
    let mut out = [0u8; 8];
    let r = csl_ffi_kani::lz4_bounded::decompress_into(&src, &mut out, exp, max_out);
    if let Ok(written) = r {
        assert!(
            written == exp && written <= max_out && written <= out.len() && exp <= 255 * 6 + 16
        );
    }
    kani::cover!(matches!(r, Ok(w) if w > 6), "match copy expansion taken");
    kani::cover!(r == Err(Lz4Error::Bound), "match expansion over bound rejected");
    kani::cover!(r == Err(Lz4Error::Corrupt), "invalid match offset rejected");
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
pub fn lz4_decompress_bounded_in_bounds() {
    let mut src: [u8; 4] = kani::any();
    let lit_n: u8 = kani::any();
    let match_n: u8 = kani::any();
    kani::assume(lit_n <= 3 && match_n <= 1);
    src[0] = (lit_n << 4) | match_n;
    let n: usize = kani::any();
    kani::assume(n <= 4);
    let exp: usize = kani::any();
    kani::assume(exp <= 4);
    let max_out: usize = kani::any();
    kani::assume(max_out <= 4);
    let mut out = [0u8; 4];
    let r = csl_ffi_kani::lz4_bounded::decompress_into(&src[..n], &mut out, exp, max_out);
    if let Ok(written) = r {
        assert!(
            written == exp
                && written <= max_out
                && written <= out.len()
                && exp <= 255usize.saturating_mul(n).saturating_add(16)
        );
    }
    kani::cover!(r.is_ok(), "valid bounded decompress reachable");
    kani::cover!(r.is_err(), "invalid or over-bound decompress rejected");
}

#[cfg(test)]
#[test]
fn ratio_clamp_rejects_one_past_slack_and_defers_to_bound() {
    use csl_ffi_kani::lz4_bounded::{decompress_into, Lz4Error};

    let mut out = [0xa5; 272];
    assert_eq!(decompress_into(&[], &mut out, 17, 16), Err(Lz4Error::Bound));
    assert_eq!(decompress_into(&[], &mut out, 17, 64), Err(Lz4Error::Ratio));
    // One compressed byte allows 255 + 16 bytes. At equality the decoder runs.
    assert_eq!(decompress_into(&[0], &mut out, 272, 272), Err(Lz4Error::Ratio));
    assert_eq!(out, [0xa5; 272]);
    assert_eq!(decompress_into(&[0], &mut out, 271, 272), Err(Lz4Error::Len));
}

#[cfg(test)]
#[test]
fn six_byte_match_repeats_the_literal_before_the_tail() {
    use csl_ffi_kani::lz4_bounded::{decompress_into, Lz4Error};

    let mut src = [0x14, b'a', 1, 0, 0x10, b'z'];
    let mut out = [0u8; 16];
    assert_eq!(decompress_into(&src, &mut out, 10, 16), Ok(10));
    assert_eq!(&out[..10], b"aaaaaaaaaz");
    src[2] = 2;
    assert_eq!(decompress_into(&src, &mut out, 10, 16), Err(Lz4Error::Corrupt));
}

#[cfg(test)]
#[test]
fn literal_block_requires_exact_length() {
    use csl_ffi_kani::lz4_bounded::decompress_into;

    let src = b"\x50hello";
    let mut out = [0u8; 32];
    assert_eq!(decompress_into(src, &mut out[..], 5, 32), Ok(5));
    assert_eq!(&out[..5], b"hello");
    assert_eq!(out[5..], [0; 27]);
    assert!(decompress_into(src, &mut out[..4], 5, 32).is_err());
    for exp in [4, 6] {
        assert!(decompress_into(src, &mut out[..], exp, 32).is_err());
    }
    assert!(decompress_into(&src[..5], &mut out[..], 5, 32).is_err());
}

#[cfg(test)]
#[test]
fn overlapping_match_respects_output_limit() {
    use csl_ffi_kani::lz4_bounded::decompress_into;

    // Four literals, a 23-byte match at distance four, then five literals.
    let src = b"\x4fabcd\x04\x00\x04\x50dabcd";
    let mut out = [0u8; 32];
    assert_eq!(decompress_into(src, &mut out[..], 32, 32), Ok(32));
    assert_eq!(out[..], b"abcd".repeat(8));
    assert!(decompress_into(src, &mut out[..], 32, 31).is_err());

    // A one-byte increase in match length would expand to 33 bytes.
    let mut over = *src;
    over[7] += 1;
    assert!(decompress_into(&over, &mut out[..], 33, 32).is_err());
    let mut invalid = *src;
    invalid[5] = 0;
    assert!(decompress_into(&invalid, &mut out[..], 32, 32).is_err());
}
