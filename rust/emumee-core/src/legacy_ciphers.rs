//! Legacy digests and block ciphers behind the Windows RSA and DSS providers:
//! MD2, MD4 and the decryption side of DES, triple DES, RC2 and AES. Each is a
//! self-contained reference implementation whose known answers in the tests come
//! from the installed Windows providers.

#[rustfmt::skip]
const MD2_TABLE: [u8; 256] = [
    0x29, 0x2e, 0x43, 0xc9, 0xa2, 0xd8, 0x7c, 0x01, 0x3d, 0x36, 0x54, 0xa1, 0xec, 0xf0, 0x06, 0x13,
    0x62, 0xa7, 0x05, 0xf3, 0xc0, 0xc7, 0x73, 0x8c, 0x98, 0x93, 0x2b, 0xd9, 0xbc, 0x4c, 0x82, 0xca,
    0x1e, 0x9b, 0x57, 0x3c, 0xfd, 0xd4, 0xe0, 0x16, 0x67, 0x42, 0x6f, 0x18, 0x8a, 0x17, 0xe5, 0x12,
    0xbe, 0x4e, 0xc4, 0xd6, 0xda, 0x9e, 0xde, 0x49, 0xa0, 0xfb, 0xf5, 0x8e, 0xbb, 0x2f, 0xee, 0x7a,
    0xa9, 0x68, 0x79, 0x91, 0x15, 0xb2, 0x07, 0x3f, 0x94, 0xc2, 0x10, 0x89, 0x0b, 0x22, 0x5f, 0x21,
    0x80, 0x7f, 0x5d, 0x9a, 0x5a, 0x90, 0x32, 0x27, 0x35, 0x3e, 0xcc, 0xe7, 0xbf, 0xf7, 0x97, 0x03,
    0xff, 0x19, 0x30, 0xb3, 0x48, 0xa5, 0xb5, 0xd1, 0xd7, 0x5e, 0x92, 0x2a, 0xac, 0x56, 0xaa, 0xc6,
    0x4f, 0xb8, 0x38, 0xd2, 0x96, 0xa4, 0x7d, 0xb6, 0x76, 0xfc, 0x6b, 0xe2, 0x9c, 0x74, 0x04, 0xf1,
    0x45, 0x9d, 0x70, 0x59, 0x64, 0x71, 0x87, 0x20, 0x86, 0x5b, 0xcf, 0x65, 0xe6, 0x2d, 0xa8, 0x02,
    0x1b, 0x60, 0x25, 0xad, 0xae, 0xb0, 0xb9, 0xf6, 0x1c, 0x46, 0x61, 0x69, 0x34, 0x40, 0x7e, 0x0f,
    0x55, 0x47, 0xa3, 0x23, 0xdd, 0x51, 0xaf, 0x3a, 0xc3, 0x5c, 0xf9, 0xce, 0xba, 0xc5, 0xea, 0x26,
    0x2c, 0x53, 0x0d, 0x6e, 0x85, 0x28, 0x84, 0x09, 0xd3, 0xdf, 0xcd, 0xf4, 0x41, 0x81, 0x4d, 0x52,
    0x6a, 0xdc, 0x37, 0xc8, 0x6c, 0xc1, 0xab, 0xfa, 0x24, 0xe1, 0x7b, 0x08, 0x0c, 0xbd, 0xb1, 0x4a,
    0x78, 0x88, 0x95, 0x8b, 0xe3, 0x63, 0xe8, 0x6d, 0xe9, 0xcb, 0xd5, 0xfe, 0x3b, 0x00, 0x1d, 0x39,
    0xf2, 0xef, 0xb7, 0x0e, 0x66, 0x58, 0xd0, 0xe4, 0xa6, 0x77, 0x72, 0xf8, 0xeb, 0x75, 0x4b, 0x0a,
    0x31, 0x44, 0x50, 0xb4, 0x8f, 0xed, 0x1f, 0x1a, 0xdb, 0x99, 0x8d, 0x33, 0x9f, 0x11, 0x83, 0x14,
];

#[rustfmt::skip]
const RC2_TABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

/// MD2 (RFC 1319) of `data`.
pub fn md2(data: &[u8]) -> [u8; 16] {
    let padding = 16 - data.len() % 16;
    let mut message = data.to_vec();
    message.resize(data.len() + padding, padding as u8);
    let mut checksum = [0u8; 16];
    let mut last = 0;
    for block in message.chunks_exact(16) {
        for (sum, byte) in checksum.iter_mut().zip(block) {
            *sum ^= MD2_TABLE[usize::from(byte ^ last)];
            last = *sum;
        }
    }
    message.extend_from_slice(&checksum);
    let mut state = [0u8; 48];
    for block in message.chunks_exact(16) {
        for (index, byte) in block.iter().enumerate() {
            state[16 + index] = *byte;
            state[32 + index] = byte ^ state[index];
        }
        let mut carry = 0u8;
        for round in 0..18u8 {
            for byte in &mut state {
                *byte ^= MD2_TABLE[usize::from(carry)];
                carry = *byte;
            }
            carry = carry.wrapping_add(round);
        }
    }
    state[..16].try_into().unwrap()
}

/// MD4 (RFC 1320) of `data`.
pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&(data.len() as u64).wrapping_mul(8).to_le_bytes());
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    const SHIFTS: [[u32; 4]; 3] = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];
    const THIRD: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
    for block in message.chunks_exact(64) {
        let word = |index: usize| {
            u32::from_le_bytes(block[index * 4..index * 4 + 4].try_into().unwrap())
        };
        let [mut a, mut b, mut c, mut d] = state;
        for step in 0..48 {
            let (mix, constant, index) = match step / 16 {
                0 => ((b & c) | (!b & d), 0, step),
                1 => ((b & c) | (b & d) | (c & d), 0x5a82_7999, step % 4 * 4 + step % 16 / 4),
                _ => (b ^ c ^ d, 0x6ed9_eba1, THIRD[step % 16]),
            };
            let next = a
                .wrapping_add(mix)
                .wrapping_add(word(index))
                .wrapping_add(constant)
                .rotate_left(SHIFTS[step / 16][step % 4]);
            (a, b, c, d) = (d, next, b, c);
        }
        for (total, value) in state.iter_mut().zip([a, b, c, d]) {
            *total = total.wrapping_add(value);
        }
    }
    let mut out = [0; 16];
    for (bytes, word) in out.chunks_exact_mut(4).zip(state) {
        bytes.copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// A keyed block cipher that decrypts one block at a time.
#[derive(Clone, Debug)]
pub enum BlockCipher {
    /// One DES key schedule, or three applied as decrypt, encrypt, decrypt.
    Des(Vec<[u64; 16]>),
    Rc2(Box<[u16; 64]>),
    /// AES round keys, one 16-byte block each.
    Aes(Vec<[u8; 16]>),
}

impl BlockCipher {
    /// DES for an 8-byte key, triple DES for 16 or 24 bytes. Parity is ignored.
    pub fn des(key: &[u8]) -> Self {
        let part = |index: usize| {
            des_schedule(u64::from_be_bytes(key[index * 8..index * 8 + 8].try_into().unwrap()))
        };
        Self::Des(match key.len() {
            8 => vec![part(0)],
            16 => vec![part(0), part(1), part(0)],
            24 => vec![part(0), part(1), part(2)],
            length => panic!("a DES key has 8, 16 or 24 bytes, not {length}"),
        })
    }

    /// RC2 (RFC 2268) with `bits` effective key bits.
    pub fn rc2(key: &[u8], bits: usize) -> Self {
        assert!((1..=128).contains(&key.len()) && (1..=1024).contains(&bits));
        let mut expanded = [0u8; 128];
        expanded[..key.len()].copy_from_slice(key);
        for index in key.len()..128 {
            let sum = expanded[index - 1].wrapping_add(expanded[index - key.len()]);
            expanded[index] = RC2_TABLE[usize::from(sum)];
        }
        let bytes = bits.div_ceil(8);
        let mask = 0xffu8 >> (8 * bytes - bits);
        expanded[128 - bytes] = RC2_TABLE[usize::from(expanded[128 - bytes] & mask)];
        for index in (0..128 - bytes).rev() {
            expanded[index] =
                RC2_TABLE[usize::from(expanded[index + 1] ^ expanded[index + bytes])];
        }
        let mut words = Box::new([0u16; 64]);
        for (word, pair) in words.iter_mut().zip(expanded.chunks_exact(2)) {
            *word = u16::from_le_bytes([pair[0], pair[1]]);
        }
        Self::Rc2(words)
    }

    /// AES for a 16, 24 or 32-byte key.
    pub fn aes(key: &[u8]) -> Self {
        assert!(matches!(key.len(), 16 | 24 | 32));
        let sbox = aes_sbox();
        let words = key.len() / 4;
        let mut schedule: Vec<[u8; 4]> =
            key.chunks_exact(4).map(|word| word.try_into().unwrap()).collect();
        let mut constant = 1u8;
        for index in words..4 * (words + 7) {
            let mut word = schedule[index - 1];
            if index % words == 0 {
                word.rotate_left(1);
                word = word.map(|byte| sbox[usize::from(byte)]);
                word[0] ^= constant;
                constant = double(constant);
            } else if words == 8 && index % 8 == 4 {
                word = word.map(|byte| sbox[usize::from(byte)]);
            }
            for (byte, earlier) in word.iter_mut().zip(schedule[index - words]) {
                *byte ^= earlier;
            }
            schedule.push(word);
        }
        Self::Aes(
            schedule
                .chunks_exact(4)
                .map(|round| round.concat().try_into().unwrap())
                .collect(),
        )
    }

    pub fn block_size(&self) -> usize {
        if matches!(self, Self::Aes(_)) { 16 } else { 8 }
    }

    /// Decrypt whole blocks in CBC mode, moving `chain` on to the last ciphertext.
    pub fn decrypt_cbc(&self, chain: &mut [u8], data: &mut [u8]) {
        let size = self.block_size();
        assert!(chain.len() == size && data.len() % size == 0);
        for block in data.chunks_exact_mut(size) {
            let sealed = block.to_vec();
            self.decrypt_block(block);
            for (byte, previous) in block.iter_mut().zip(chain.iter()) {
                *byte ^= previous;
            }
            chain.copy_from_slice(&sealed);
        }
    }

    fn decrypt_block(&self, block: &mut [u8]) {
        match self {
            Self::Des(schedules) => {
                let mut value = u64::from_be_bytes((&*block).try_into().unwrap());
                for (index, schedule) in schedules.iter().enumerate().rev() {
                    value = des_block(schedule, value, index % 2 == 0);
                }
                block.copy_from_slice(&value.to_be_bytes());
            }
            Self::Rc2(key) => rc2_block(key, block),
            Self::Aes(rounds) => aes_block(rounds, block),
        }
    }
}

fn rc2_block(key: &[u16; 64], block: &mut [u8]) {
    const SHIFTS: [u32; 4] = [1, 2, 3, 5];
    let mut words = [0u16; 4];
    for (word, pair) in words.iter_mut().zip(block.chunks_exact(2)) {
        *word = u16::from_le_bytes([pair[0], pair[1]]);
    }
    for round in 0..16 {
        if round == 5 || round == 11 {
            for index in (0..4).rev() {
                let pick = usize::from(words[(index + 3) % 4] & 63);
                words[index] = words[index].wrapping_sub(key[pick]);
            }
        }
        for index in (0..4).rev() {
            let (one, two, three) =
                (words[(index + 3) % 4], words[(index + 2) % 4], words[(index + 1) % 4]);
            words[index] = words[index]
                .rotate_right(SHIFTS[index])
                .wrapping_sub(key[(15 - round) * 4 + index])
                .wrapping_sub(one & two)
                .wrapping_sub(!one & three);
        }
    }
    for (pair, word) in block.chunks_exact_mut(2).zip(words) {
        pair.copy_from_slice(&word.to_le_bytes());
    }
}

fn double(value: u8) -> u8 {
    (value << 1) ^ if value & 0x80 != 0 { 0x1b } else { 0 }
}

/// The product of two elements of the AES field.
fn multiply(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0;
    while right != 0 {
        if right & 1 != 0 {
            product ^= left;
        }
        left = double(left);
        right >>= 1;
    }
    product
}

fn aes_sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    // 3 generates the field and 0xf6 is its inverse, so the two walks stay inverse.
    let (mut value, mut inverse) = (1u8, 1u8);
    loop {
        table[usize::from(value)] = inverse
            ^ inverse.rotate_left(1)
            ^ inverse.rotate_left(2)
            ^ inverse.rotate_left(3)
            ^ inverse.rotate_left(4)
            ^ 0x63;
        value = multiply(value, 3);
        inverse = multiply(inverse, 0xf6);
        if value == 1 {
            break;
        }
    }
    table[0] = 0x63;
    table
}

/// The inverse S-box and the products of every byte with 14, 11, 13 and 9.
struct AesTables {
    inverse: [u8; 256],
    products: [[u8; 256]; 4],
}

fn aes_tables() -> &'static AesTables {
    static TABLES: std::sync::OnceLock<AesTables> = std::sync::OnceLock::new();
    TABLES.get_or_init(|| {
        let mut inverse = [0u8; 256];
        for (index, value) in aes_sbox().into_iter().enumerate() {
            inverse[usize::from(value)] = index as u8;
        }
        let products = [14, 11, 13, 9]
            .map(|factor| std::array::from_fn(|value| multiply(value as u8, factor)));
        AesTables { inverse, products }
    })
}

fn aes_block(rounds: &[[u8; 16]], block: &mut [u8]) {
    let tables = aes_tables();
    let mix_key = |block: &mut [u8], key: &[u8; 16]| {
        for (byte, part) in block.iter_mut().zip(key) {
            *byte ^= part;
        }
    };
    mix_key(block, &rounds[rounds.len() - 1]);
    for (index, key) in rounds.iter().enumerate().rev().skip(1) {
        let before: [u8; 16] = (&*block).try_into().unwrap();
        for (at, byte) in block.iter_mut().enumerate() {
            // Row r moves right by r columns.
            let source = (at + 16 - 4 * (at % 4)) % 16;
            *byte = tables.inverse[usize::from(before[source])];
        }
        mix_key(block, key);
        if index == 0 {
            break;
        }
        for column in block.chunks_exact_mut(4) {
            let old: [u8; 4] = (&*column).try_into().unwrap();
            for (row, byte) in column.iter_mut().enumerate() {
                *byte = (0..4).fold(0, |sum, step| {
                    sum ^ tables.products[step][usize::from(old[(row + step) % 4])]
                });
            }
        }
    }
}

#[rustfmt::skip]
const DES_PERMUTED_1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];
#[rustfmt::skip]
const DES_PERMUTED_2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
#[rustfmt::skip]
const DES_INITIAL: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
#[rustfmt::skip]
const DES_FINAL: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
#[rustfmt::skip]
const DES_MIX: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
];
#[rustfmt::skip]
const DES_BOXES: [[u8; 64]; 8] = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
];

/// Gather bits of a `width`-bit value; positions count from 1 at the top bit.
fn permute(value: u64, width: u32, positions: &[u8]) -> u64 {
    positions
        .iter()
        .fold(0, |out, position| out << 1 | (value >> (width - u32::from(*position)) & 1))
}

fn des_schedule(key: u64) -> [u64; 16] {
    let halves = permute(key, 64, &DES_PERMUTED_1);
    let (mut left, mut right) = (halves >> 28, halves & 0xfff_ffff);
    std::array::from_fn(|round| {
        let shift = if matches!(round, 0 | 1 | 8 | 15) { 1 } else { 2 };
        left = (left << shift | left >> (28 - shift)) & 0xfff_ffff;
        right = (right << shift | right >> (28 - shift)) & 0xfff_ffff;
        permute(left << 28 | right, 56, &DES_PERMUTED_2)
    })
}

fn des_block(schedule: &[u64; 16], block: u64, decrypt: bool) -> u64 {
    let value = permute(block, 64, &DES_INITIAL);
    let (mut left, mut right) = ((value >> 32) as u32, value as u32);
    for round in 0..16 {
        let key = schedule[if decrypt { 15 - round } else { round }];
        let mut mixed = 0u32;
        for (index, table) in DES_BOXES.iter().enumerate() {
            // Six bits of the half, starting one bit before nibble `index`.
            let window = right.rotate_left(4 * index as u32 + 5) as u64 & 63;
            let input = (window ^ (key >> (42 - 6 * index)) & 63) as usize;
            let cell = (input & 0x20) | (input & 1) << 4 | (input >> 1 & 15);
            mixed = mixed << 4 | u32::from(table[cell]);
        }
        let mixed = permute(u64::from(mixed), 32, &DES_MIX) as u32;
        (left, right) = (right, left ^ mixed);
    }
    permute(u64::from(right) << 32 | u64::from(left), 64, &DES_FINAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::sha1;

    fn bytes(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|at| u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn digests_match_the_windows_providers() {
        let long = [b'a'; 70];
        for (data, two, four) in [
            (&b""[..], "8350e5a3e24c153df2275c9f80692773", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            (b"abc", "da853b0d3f88d99b30283a69e6ded6bb", "a448017aaf21d8525fc10ae87aa6729d"),
            (&long, "eb41810521bec994c33402bb4d73bc4b", "df01fc1e5dd0bfc600db67201c977efc"),
        ] {
            assert_eq!(md2(data).to_vec(), bytes(two));
            assert_eq!(md4(data).to_vec(), bytes(four));
        }
    }

    /// Ciphertexts CryptEncrypt produced for keys derived from SHA-1("pw").
    #[test]
    fn block_ciphers_decrypt_windows_ciphertexts() {
        let hash = sha1(b"pw");
        let long = bytes("38b767cd5c0e30c9e806eb59d142e89e4f34cb060ad72360ce20e7b4d21b56e8");
        let text = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        for (cipher, sealed) in [
            (
                BlockCipher::rc2(&hash[..16], 128),
                "01843ed10669dd717aca23be566c08dec3e5c7482e855cacefc5b881e4254fecc7a1908eaa269f53",
            ),
            (
                BlockCipher::des(&hash[..8]),
                "ce4d3d2a4239f5ce08731aec772114e943a625fafbfd4416dfb2087c56d2fb5e76c725ae5432afb7",
            ),
            (
                BlockCipher::des(&long[..24]),
                "43266f51223d941107d9cf545668ad7f2b0c0cacb063fc6872e84d66c28ecd68f80135e61cb391d9",
            ),
            (
                BlockCipher::aes(&long[..16]),
                "6a56d0cc31a3e0774d785b6e734586099d41e9356524e9b602402f29ab65a21f\
                 24c172a65a4aeffb7a61e0f46f8d5f00",
            ),
            (
                BlockCipher::aes(&long),
                "b71719273cf6a3fd523216f9055190aa39be50c7bc0ca1f1388d0b89b7d9ab30\
                 cda18b234887d94cca2a585fa39e8627",
            ),
        ] {
            let mut data = bytes(sealed);
            let mut chain = vec![0; cipher.block_size()];
            cipher.decrypt_cbc(&mut chain, &mut data);
            assert_eq!(&data[..text.len()], text);
            let padding = data.len() - text.len();
            assert!(data[text.len()..].iter().all(|byte| usize::from(*byte) == padding));
        }
    }

    /// Eight zero bytes and a padding block under every other key shape.
    #[test]
    fn short_and_salted_keys_match_windows() {
        let hash = sha1(b"pw");
        let mut salted = hash[..5].to_vec();
        salted.resize(16, 0);
        let long = bytes("38b767cd5c0e30c9e806eb59d142e89e4f34cb060ad72360");
        for (cipher, sealed) in [
            (BlockCipher::rc2(&salted, 40), "4538adb896e57fe77425c38a943e30fa"),
            (BlockCipher::rc2(&hash[..7], 40), "90b1217dbb799688e5c41e173cf9f3cc"),
            (BlockCipher::rc2(&hash[..7], 56), "731615332f719b5e0f3487e48ff19188"),
            (BlockCipher::des(&hash[..16]), "7ac21faa5f0ed404f54c78c7a43cde9a"),
            (BlockCipher::aes(&long), "9c394b94edcfe572489ca2f38b41d2d0"),
        ] {
            let mut data = bytes(sealed);
            let mut chain = vec![0; cipher.block_size()];
            cipher.decrypt_cbc(&mut chain, &mut data);
            assert_eq!(data, [[0; 8], [8; 8]].concat());
        }
    }
}
