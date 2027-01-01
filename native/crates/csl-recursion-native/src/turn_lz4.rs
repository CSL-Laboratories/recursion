//! TBW1 uses the greedy match choices of events.turn_codec. Equivalent
//! LZ4 streams can have different bytes, changing the next frame's digest.
use crate::{Status, MAX_FRAME_BYTES};

const BOUND: &str = "E_LZ4_BOUND";
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const LAST_START: usize = 12;

fn extra_len(n: usize) -> usize {
    if n < 15 { 0 } else { 1 + (n - 15) / 255 }
}

fn extend(out: &mut Vec<u8>, n: usize) {
    if n >= 15 {
        out.resize(out.len() + (n - 15) / 255, 255);
        out.push(((n - 15) % 255) as u8);
    }
}

fn sequence(out: &mut Vec<u8>, max: usize, literals: &[u8], offset: u16, matched: usize) -> Status<()> {
    let n = literals.len();
    let code = matched.saturating_sub(MIN_MATCH);
    let size = 1 + extra_len(n) + n + if offset == 0 { 0 } else { 2 + extra_len(code) };
    if size > max - out.len() {
        return Err(BOUND);
    }
    out.push(((n.min(15) << 4) | code.min(15)) as u8);
    extend(out, n);
    out.extend_from_slice(literals);
    if offset != 0 {
        out.extend_from_slice(&offset.to_le_bytes());
        extend(out, code);
    }
    Ok(())
}

// Positions are relative to the whole batch. A slot from a previous
// block never matches, so short blocks need no table clear between calls.
#[derive(Default)]
pub struct Encoder {
    table: Vec<u32>,
    base: u32,
}

impl Encoder {
    pub fn compress(&mut self, src: &[u8], max: usize) -> Status<Vec<u8>> {
        let n = src.len();
        if n > MAX_FRAME_BYTES || !(1..=MAX_FRAME_BYTES).contains(&max) {
            return Err(BOUND);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(max.min(1 + extra_len(n) + n)).map_err(|_| BOUND)?;
        let (mut anchor, mut pos) = (0, 0);
        if n > LAST_START {
            let bits = if n <= 4096 { 12 } else { 14 };
            if self.base > u32::MAX - n as u32 {
                self.table.clear();
                self.base = 0;
            }
            let base = self.base;
            self.base += n as u32;
            if self.table.len() < 1 << bits {
                self.table.resize(1 << bits, u32::MAX);
            }
            while pos <= n - LAST_START {
                let word = u32::from_le_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]);
                let slot = word.wrapping_mul(2_654_435_761) >> (32 - bits);
                let old = std::mem::replace(&mut self.table[slot as usize], base + pos as u32);
                let mut prev = old.wrapping_sub(base) as usize;
                if prev >= pos || pos - prev > u16::MAX as usize || src[prev..prev + 4] != src[pos..pos + 4] {
                    pos += 1;
                    continue;
                }
                while pos > anchor && prev > 0 && src[prev - 1] == src[pos - 1] {
                    pos -= 1;
                    prev -= 1;
                }
                let mut len = MIN_MATCH;
                let room = n - LAST_LITERALS - pos;
                while len + 32 <= room && src[pos + len..pos + len + 32] == src[prev + len..prev + len + 32] {
                    len += 32;
                }
                while len < room && src[pos + len] == src[prev + len] {
                    len += 1;
                }
                sequence(&mut out, max, &src[anchor..pos], (pos - prev) as u16, len)?;
                pos += len;
                anchor = pos;
            }
        }
        sequence(&mut out, max, &src[anchor..], 0, 0)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_are_independent_across_position_wrap() -> Status<()> {
        let mut encoder = Encoder { table: Vec::new(), base: u32::MAX - 100 };
        for n in [42, 42, 1024, 8192, 32] {
            let src = vec![b'a'; n];
            assert_eq!(encoder.compress(&src, n)?, Encoder::default().compress(&src, n)?);
        }
        Ok(())
    }

    #[test]
    fn exact_fit_and_extended_lengths() -> Status<()> {
        let mut encoder = Encoder::default();
        assert_eq!(encoder.compress(b"", 1)?, [0]);
        assert_eq!(encoder.compress(&[b'a'; 13], 10)?, b"\x13a\x01\x00\x50aaaaa");
        for n in [1, 12, 15, 270, 280, 4096, 4097, MAX_FRAME_BYTES] {
            let src = vec![7; n];
            let block = Encoder::default().compress(&src, MAX_FRAME_BYTES)?;
            assert_eq!(encoder.compress(&src, block.len() - 1), Err(BOUND));
            assert_eq!(encoder.compress(&src, block.len())?, block);
            assert_eq!(crate::boundary::decompress(&block, n, n).as_deref(), Ok(src.as_slice()));
        }
        Ok(())
    }
}
