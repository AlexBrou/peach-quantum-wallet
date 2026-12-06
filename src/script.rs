//! Bitcoin Script helpers: pushes, script numbers, parsing, operation counting. Mirrors `qsb2/script.py`.

pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_PUSHDATA4: u8 = 0x4e;
pub const OP_1: u8 = 0x51;
pub const OP_DROP: u8 = 0x75;
pub const OP_2DROP: u8 = 0x6d;
pub const OP_OVER: u8 = 0x78;
pub const OP_PICK: u8 = 0x79;
pub const OP_ROLL: u8 = 0x7a;
pub const OP_SIZE: u8 = 0x82;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_ADD: u8 = 0x93;
pub const OP_RIPEMD160: u8 = 0xa6;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_CODESEPARATOR: u8 = 0xab;
pub const OP_CHECKSIG: u8 = 0xac;
pub const OP_CHECKSIGVERIFY: u8 = 0xad;

pub const MAX_OPS: usize = 201;
/// The standard limit on a P2WSH witness script (policy, not consensus).
pub const MAX_STANDARD_P2WSH_SCRIPT: usize = 3600;
/// The standard limit on a P2WSH witness item other than the script.
pub const MAX_STANDARD_P2WSH_ITEM: usize = 80;
pub const MAX_STANDARD_P2WSH_ITEMS: usize = 100;

/// The shortest push of a byte string.
pub fn push(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut out = Vec::with_capacity(n + 3);
    if n == 0 {
        out.push(OP_0);
    } else if n <= 75 {
        out.push(n as u8);
    } else if n <= 255 {
        out.push(OP_PUSHDATA1);
        out.push(n as u8);
    } else if n <= 520 {
        out.push(OP_PUSHDATA2);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        panic!("a push of more than 520 bytes");
    }
    out.extend_from_slice(data);
    out
}

/// A script number in its shortest form.
pub fn encode_num(v: i64) -> Vec<u8> {
    if v == 0 {
        return vec![];
    }
    let mut out = Vec::new();
    let mut a = v.unsigned_abs();
    while a > 0 {
        out.push((a & 0xff) as u8);
        a >>= 8;
    }
    if out.last().unwrap() & 0x80 != 0 {
        out.push(if v < 0 { 0x80 } else { 0 });
    } else if v < 0 {
        *out.last_mut().unwrap() |= 0x80;
    }
    out
}

/// The shortest push of a number: OP_0, OP_1 .. OP_16, or bytes.
pub fn num(v: i64) -> Vec<u8> {
    if v == 0 {
        vec![OP_0]
    } else if (1..=16).contains(&v) {
        vec![OP_1 + (v as u8) - 1]
    } else {
        push(&encode_num(v))
    }
}

/// (opcode, start, end) of each item of a script.
pub fn parse(script: &[u8]) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < script.len() {
        let o = script[i];
        let mut j = i + 1;
        if (1..=0x4b).contains(&o) {
            j += o as usize;
        } else if o == OP_PUSHDATA1 {
            j += 1 + script[i + 1] as usize;
        } else if o == OP_PUSHDATA2 {
            j += 2 + u16::from_le_bytes([script[i + 1], script[i + 2]]) as usize;
        } else if o == OP_PUSHDATA4 {
            j += 4 + u32::from_le_bytes(script[i + 1..i + 5].try_into().unwrap()) as usize;
        }
        assert!(j <= script.len(), "a push runs past the end of the script");
        out.push((o, i, j));
        i = j;
    }
    out
}

/// The byte offsets just after each OP_CODESEPARATOR.
pub fn separators_after(script: &[u8]) -> Vec<usize> {
    parse(script).into_iter().filter(|(o, _, _)| *o == OP_CODESEPARATOR).map(|(_, _, end)| end).collect()
}

/// Counted operations as Bitcoin Core counts them for the 201 limit (no CHECKMULTISIG here).
pub fn count_ops(script: &[u8]) -> usize {
    parse(script).into_iter().filter(|(o, _, _)| *o > 0x60).count()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numbers() {
        assert_eq!(encode_num(0), Vec::<u8>::new());
        assert_eq!(encode_num(127), vec![0x7f]);
        assert_eq!(encode_num(128), vec![0x80, 0x00]);
        assert_eq!(encode_num(-1), vec![0x81]);
        assert_eq!(num(16), vec![0x60]);
        assert_eq!(num(17), vec![0x01, 0x11]);
        assert_eq!(num(200), vec![0x02, 0xc8, 0x00]);
    }
}
