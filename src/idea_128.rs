use hkdf::Hkdf;
use sha2::Sha512;
use sha3::{
    Digest as Sha3Digest, Sha3_256, Shake256,
    digest::{ExtendableOutput, Update as DigestUpdate, XofReader},
};
use std::fmt;
use std::thread;

const IDEA_ROUNDS: usize = 8;
const IDEA_SUBKEYS: usize = 52;
const IDEA_SUBKEY_BYTES: usize = IDEA_SUBKEYS * 2;
const IDEA_INSTANCES: usize = 12;
const INITIAL_XOR_KEY_BYTES: usize = 16;
const SUM_KEY_BYTES: usize = 16;
const CTR_COUNTER_BYTES: usize = 16;
pub const IDEA128_MESSAGE_NONCE_BYTES: usize = 32;
const BLOCK_SIZE: usize = 16;
const MODULO: i32 = 65_537;
const HKDF_DIGEST_BYTES: usize = 32;
const HKDF_INFO_BYTES: usize = HKDF_DIGEST_BYTES + 2;
const HEX_DIGIT_WINDOW_BYTES: usize = 16;
const DERIVED_BYTES: usize =
    IDEA_INSTANCES * IDEA_SUBKEY_BYTES + INITIAL_XOR_KEY_BYTES + SUM_KEY_BYTES + CTR_COUNTER_BYTES;
const PI_HEX_DIGIT_WINDOWS: [&str; 4] = [
    "14159265358979323846264338327950",
    "28841971693993751058209749445923",
    "07816406286208998628034825342117",
    "06798214808651328230664709384460",
];
const EULER_HEX_DIGIT_WINDOWS: [&str; 4] = [
    "71828182845904523536028747135266",
    "24977572470936999595749669676277",
    "24076630353547594571382178525166",
    "42742746639193200305992181741359",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Idea128KeySize {
    Bits128,
    Bits256,
    Bits384,
    Bits512,
}

impl Idea128KeySize {
    pub fn bytes(self) -> usize {
        match self {
            Self::Bits128 => 16,
            Self::Bits256 => 32,
            Self::Bits384 => 48,
            Self::Bits512 => 64,
        }
    }

    pub fn bits(self) -> u16 {
        (self.bytes() * 8) as u16
    }

    fn derivation_index(self) -> usize {
        match self {
            Self::Bits128 => 0,
            Self::Bits256 => 1,
            Self::Bits384 => 2,
            Self::Bits512 => 3,
        }
    }

    fn hkdf_output_bytes(self) -> usize {
        match self {
            Self::Bits128 => 64,
            Self::Bits256 => 128,
            Self::Bits384 => 256,
            Self::Bits512 => 512,
        }
    }
}

#[derive(Debug)]
pub enum Idea128Error {
    InvalidUserKeyLength { expected: usize, actual: usize },
    KeyDerivationFailed,
}

impl fmt::Display for Idea128Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUserKeyLength { expected, actual } => write!(
                formatter,
                "invalid IDEA-128 user key length: expected {expected} bytes, got {actual}"
            ),
            Self::KeyDerivationFailed => write!(formatter, "IDEA-128 key derivation failed"),
        }
    }
}

impl std::error::Error for Idea128Error {}

pub type Result<T> = std::result::Result<T, Idea128Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Idea128 {
    key_size: Idea128KeySize,
    message_nonce: [u8; IDEA128_MESSAGE_NONCE_BYTES],
    ideas: [Idea128Primitive; IDEA_INSTANCES],
    initial_xor_key: u128,
    final_sum_key: u128,
    counter_high: u64,
    counter_low_start: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Idea128Primitive {
    encryption_subkeys: [u16; IDEA_SUBKEYS],
    decryption_subkeys: [u16; IDEA_SUBKEYS],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DerivedMaterial {
    instance_subkeys: [[u16; IDEA_SUBKEYS]; IDEA_INSTANCES],
    initial_xor_key: u128,
    final_sum_key: u128,
    counter_high: u64,
    counter_low_start: u64,
}

impl Idea128 {
    pub fn new(user_key: &[u8], key_size: Idea128KeySize) -> Result<Self> {
        Self::new_with_nonce(user_key, key_size, [0; IDEA128_MESSAGE_NONCE_BYTES])
    }

    pub fn new_with_nonce(
        user_key: &[u8],
        key_size: Idea128KeySize,
        message_nonce: [u8; IDEA128_MESSAGE_NONCE_BYTES],
    ) -> Result<Self> {
        validate_key_length(user_key, key_size)?;
        let material = derive_material(user_key, key_size, &message_nonce)?;

        Ok(Self {
            key_size,
            message_nonce,
            ideas: material.instance_subkeys.map(Idea128Primitive::new),
            initial_xor_key: material.initial_xor_key,
            final_sum_key: material.final_sum_key,
            counter_high: material.counter_high,
            counter_low_start: material.counter_low_start,
        })
    }

    pub fn key_size(&self) -> Idea128KeySize {
        self.key_size
    }

    pub fn message_nonce(&self) -> [u8; IDEA128_MESSAGE_NONCE_BYTES] {
        self.message_nonce
    }

    pub fn initial_xor_key(&self) -> u128 {
        self.initial_xor_key
    }

    pub fn counter_high(&self) -> u64 {
        self.counter_high
    }

    pub fn counter_low_start(&self) -> u64 {
        self.counter_low_start
    }

    #[inline(always)]
    fn ctr_counter_start(&self) -> u128 {
        (u128::from(self.counter_high) << 64) | u128::from(self.counter_low_start)
    }

    pub fn encrypt_block_bytes(&self, plaintext: [u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
        let whitened_plaintext =
            (u128::from_be_bytes(plaintext) ^ self.initial_xor_key).to_be_bytes();
        let (mut a, mut b, mut c, mut d) = split_128_bit_block(whitened_plaintext);

        let (left, right) = cipher_pair_pair(
            (a, b),
            &self.ideas[0].encryption_subkeys,
            (c, d),
            &self.ideas[1].encryption_subkeys,
        );
        (a, b) = left;
        (c, d) = right;

        let (left, right) = cipher_pair_pair(
            (a, c),
            &self.ideas[2].encryption_subkeys,
            (b, d),
            &self.ideas[3].encryption_subkeys,
        );
        (a, c) = left;
        (b, d) = right;

        let (left, right) = cipher_pair_pair(
            (a, d),
            &self.ideas[4].encryption_subkeys,
            (b, c),
            &self.ideas[5].encryption_subkeys,
        );
        (a, d) = left;
        (b, c) = right;

        let (ab, cd) = encrypt_bridge_cycles(join_pair(a, b), join_pair(c, d), &self.ideas);
        let state = (u128::from(ab) << 64) | u128::from(cd);

        state.wrapping_add(self.final_sum_key).to_be_bytes()
    }

    pub fn decrypt_block_bytes(&self, ciphertext: [u8; BLOCK_SIZE]) -> [u8; BLOCK_SIZE] {
        let state = u128::from_be_bytes(ciphertext).wrapping_sub(self.final_sum_key);
        let mut ab = (state >> 64) as u64;
        let mut cd = state as u64;

        (ab, cd) = decrypt_bridge_cycles(ab, cd, &self.ideas);

        let (mut a, mut b) = split_pair(ab);
        let (mut c, mut d) = split_pair(cd);

        let (left, right) = cipher_pair_pair(
            (a, d),
            &self.ideas[4].decryption_subkeys,
            (b, c),
            &self.ideas[5].decryption_subkeys,
        );
        (a, d) = left;
        (b, c) = right;

        let (left, right) = cipher_pair_pair(
            (a, c),
            &self.ideas[2].decryption_subkeys,
            (b, d),
            &self.ideas[3].decryption_subkeys,
        );
        (a, c) = left;
        (b, d) = right;

        let (left, right) = cipher_pair_pair(
            (a, b),
            &self.ideas[0].decryption_subkeys,
            (c, d),
            &self.ideas[1].decryption_subkeys,
        );
        (a, b) = left;
        (c, d) = right;

        (u128::from_be_bytes(join_128_bit_block(a, b, c, d)) ^ self.initial_xor_key).to_be_bytes()
    }

    pub fn encrypt_blocks(&self, plaintext: &[[u8; BLOCK_SIZE]]) -> Vec<[u8; BLOCK_SIZE]> {
        plaintext
            .iter()
            .copied()
            .map(|block| self.encrypt_block_bytes(block))
            .collect()
    }

    pub fn decrypt_blocks(&self, ciphertext: &[[u8; BLOCK_SIZE]]) -> Vec<[u8; BLOCK_SIZE]> {
        ciphertext
            .iter()
            .copied()
            .map(|block| self.decrypt_block_bytes(block))
            .collect()
    }

    pub fn encrypt_bytes_parallel(&self, plaintext: &[u8], max_threads: usize) -> Vec<u8> {
        self.transform_bytes_parallel(plaintext, Idea128Operation::Encrypt, max_threads)
    }

    pub fn decrypt_bytes_parallel(&self, ciphertext: &[u8], max_threads: usize) -> Vec<u8> {
        self.transform_bytes_parallel(ciphertext, Idea128Operation::Decrypt, max_threads)
    }

    pub fn encrypt_ctr_bytes_parallel(&self, plaintext: &[u8], max_threads: usize) -> Vec<u8> {
        self.apply_ctr_bytes_parallel(plaintext, 0, max_threads)
    }

    pub fn decrypt_ctr_bytes_parallel(&self, ciphertext: &[u8], max_threads: usize) -> Vec<u8> {
        self.apply_ctr_bytes_parallel(ciphertext, 0, max_threads)
    }

    pub fn apply_ctr_bytes_parallel(
        &self,
        input: &[u8],
        counter_offset: u128,
        max_threads: usize,
    ) -> Vec<u8> {
        let mut output = vec![0; input.len()];
        let block_count = input.len().div_ceil(BLOCK_SIZE);
        if block_count == 0 {
            return output;
        }

        let available_threads = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let threads = max_threads
            .clamp(1, 8)
            .min(available_threads)
            .min(block_count);
        let blocks_per_thread = block_count.div_ceil(threads);
        let bytes_per_thread = blocks_per_thread * BLOCK_SIZE;
        let counter_start = self.ctr_counter_start();

        thread::scope(|scope| {
            for (chunk_index, (input_chunk, output_chunk)) in input
                .chunks(bytes_per_thread)
                .zip(output.chunks_mut(bytes_per_thread))
                .enumerate()
            {
                let chunk_counter_offset =
                    counter_offset.wrapping_add((chunk_index * blocks_per_thread) as u128);

                scope.spawn(move || {
                    for (block_offset, (input_block, output_block)) in input_chunk
                        .chunks(BLOCK_SIZE)
                        .zip(output_chunk.chunks_mut(BLOCK_SIZE))
                        .enumerate()
                    {
                        let counter = counter_start
                            .wrapping_add(chunk_counter_offset)
                            .wrapping_add(block_offset as u128);
                        let counter_block = ctr_counter_block(counter);
                        let keystream = self.encrypt_block_bytes(counter_block);

                        for ((output_byte, input_byte), key_byte) in
                            output_block.iter_mut().zip(input_block).zip(keystream)
                        {
                            *output_byte = *input_byte ^ key_byte;
                        }
                    }
                });
            }
        });

        output
    }

    fn transform_bytes_parallel(
        &self,
        input: &[u8],
        operation: Idea128Operation,
        max_threads: usize,
    ) -> Vec<u8> {
        assert_eq!(
            input.len() % BLOCK_SIZE,
            0,
            "IDEA-128 input must be 128-bit aligned"
        );

        let mut output = vec![0; input.len()];
        let block_count = input.len() / BLOCK_SIZE;
        if block_count == 0 {
            return output;
        }

        let available_threads = thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let threads = max_threads
            .clamp(1, 8)
            .min(available_threads)
            .min(block_count);
        let blocks_per_thread = block_count.div_ceil(threads);
        let bytes_per_thread = blocks_per_thread * BLOCK_SIZE;

        thread::scope(|scope| {
            for (input_chunk, output_chunk) in input
                .chunks(bytes_per_thread)
                .zip(output.chunks_mut(bytes_per_thread))
            {
                scope.spawn(move || {
                    for (input_block, output_block) in input_chunk
                        .chunks_exact(BLOCK_SIZE)
                        .zip(output_chunk.chunks_exact_mut(BLOCK_SIZE))
                    {
                        let mut block = [0; BLOCK_SIZE];
                        block.copy_from_slice(input_block);

                        let transformed = match operation {
                            Idea128Operation::Encrypt => self.encrypt_block_bytes(block),
                            Idea128Operation::Decrypt => self.decrypt_block_bytes(block),
                        };
                        output_block.copy_from_slice(&transformed);
                    }
                });
            }
        });

        output
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Idea128Operation {
    Encrypt,
    Decrypt,
}

impl Idea128Primitive {
    fn new(encryption_subkeys: [u16; IDEA_SUBKEYS]) -> Self {
        let decryption_subkeys = generate_decryption_subkeys(&encryption_subkeys);

        Self {
            encryption_subkeys,
            decryption_subkeys,
        }
    }

    #[inline(always)]
    fn encrypt_pair(&self, pair: (u32, u32)) -> (u32, u32) {
        cipher_pair(pair, &self.encryption_subkeys)
    }

    #[inline(always)]
    fn decrypt_pair(&self, pair: (u32, u32)) -> (u32, u32) {
        cipher_pair(pair, &self.decryption_subkeys)
    }

    #[inline(always)]
    fn encrypt_block_u64(&self, block: u64) -> u64 {
        pair_to_u64(self.encrypt_pair(split_pair(block)))
    }

    #[inline(always)]
    fn decrypt_block_u64(&self, block: u64) -> u64 {
        pair_to_u64(self.decrypt_pair(split_pair(block)))
    }
}

fn validate_key_length(user_key: &[u8], key_size: Idea128KeySize) -> Result<()> {
    let expected = key_size.bytes();
    let actual = user_key.len();

    if actual != expected {
        return Err(Idea128Error::InvalidUserKeyLength { expected, actual });
    }

    Ok(())
}

fn derive_material(
    user_key: &[u8],
    key_size: Idea128KeySize,
    message_nonce: &[u8; IDEA128_MESSAGE_NONCE_BYTES],
) -> Result<DerivedMaterial> {
    let mut hkdf_input = Vec::with_capacity(user_key.len() + IDEA128_MESSAGE_NONCE_BYTES);
    hkdf_input.extend_from_slice(user_key);
    hkdf_input.extend_from_slice(message_nonce);

    let salt = hkdf_salt(key_size);
    let info = hkdf_info(key_size);
    let mut shake_seed = vec![0; key_size.hkdf_output_bytes()];
    let hkdf = Hkdf::<Sha512>::new(Some(&salt), &hkdf_input);
    hkdf.expand(&info, &mut shake_seed)
        .map_err(|_| Idea128Error::KeyDerivationFailed)?;

    let mut derived = [0; DERIVED_BYTES];
    let mut shake = Shake256::default();
    DigestUpdate::update(&mut shake, &shake_seed);
    shake.finalize_xof().read(&mut derived);

    let mut instance_subkeys = [[0; IDEA_SUBKEYS]; IDEA_INSTANCES];
    for (subkeys, bytes) in instance_subkeys
        .iter_mut()
        .zip(derived[..IDEA_INSTANCES * IDEA_SUBKEY_BYTES].chunks_exact(IDEA_SUBKEY_BYTES))
    {
        *subkeys = bytes_to_subkeys(bytes);
    }

    let xor_key_start = IDEA_INSTANCES * IDEA_SUBKEY_BYTES;
    let sum_key_start = xor_key_start + INITIAL_XOR_KEY_BYTES;
    let counter_start = sum_key_start + SUM_KEY_BYTES;

    let mut xor_key = [0; INITIAL_XOR_KEY_BYTES];
    xor_key.copy_from_slice(&derived[xor_key_start..sum_key_start]);

    let mut sum_key = [0; SUM_KEY_BYTES];
    sum_key.copy_from_slice(&derived[sum_key_start..counter_start]);

    let mut counter_high = [0; 8];
    counter_high.copy_from_slice(&derived[counter_start..counter_start + 8]);

    let mut counter_low_start = [0; 8];
    counter_low_start.copy_from_slice(&derived[counter_start + 8..counter_start + 16]);

    Ok(DerivedMaterial {
        instance_subkeys,
        initial_xor_key: u128::from_be_bytes(xor_key),
        final_sum_key: u128::from_be_bytes(sum_key),
        counter_high: u64::from_be_bytes(counter_high),
        counter_low_start: u64::from_be_bytes(counter_low_start),
    })
}

fn hkdf_salt(key_size: Idea128KeySize) -> [u8; HKDF_DIGEST_BYTES] {
    sha3_256_from_hex_digits(PI_HEX_DIGIT_WINDOWS[key_size.derivation_index()])
}

fn hkdf_info(key_size: Idea128KeySize) -> [u8; HKDF_INFO_BYTES] {
    let digest = sha3_256_from_hex_digits(EULER_HEX_DIGIT_WINDOWS[key_size.derivation_index()]);
    let mut info = [0; HKDF_INFO_BYTES];
    info[..HKDF_DIGEST_BYTES].copy_from_slice(&digest);
    info[HKDF_DIGEST_BYTES..].copy_from_slice(&key_size.bits().to_be_bytes());
    info
}

fn sha3_256_from_hex_digits(hex_digits: &str) -> [u8; HKDF_DIGEST_BYTES] {
    let digest = Sha3_256::digest(hex_window_to_bytes(hex_digits));
    let mut output = [0; HKDF_DIGEST_BYTES];
    output.copy_from_slice(&digest);
    output
}

fn hex_window_to_bytes(hex_digits: &str) -> [u8; HEX_DIGIT_WINDOW_BYTES] {
    debug_assert_eq!(hex_digits.len(), HEX_DIGIT_WINDOW_BYTES * 2);

    let mut bytes = [0; HEX_DIGIT_WINDOW_BYTES];
    for (byte, pair) in bytes.iter_mut().zip(hex_digits.as_bytes().chunks_exact(2)) {
        *byte = (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]);
    }

    bytes
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => unreachable!("invalid hexadecimal digit in mathematical constant window"),
    }
}

fn bytes_to_subkeys(bytes: &[u8]) -> [u16; IDEA_SUBKEYS] {
    debug_assert_eq!(bytes.len(), IDEA_SUBKEY_BYTES);
    let mut subkeys = [0; IDEA_SUBKEYS];

    for (subkey, bytes) in subkeys.iter_mut().zip(bytes.chunks_exact(2)) {
        *subkey = u16::from_be_bytes([bytes[0], bytes[1]]);
    }

    subkeys
}

#[inline(always)]
fn encrypt_bridge_cycles(
    mut ab: u64,
    mut cd: u64,
    ideas: &[Idea128Primitive; IDEA_INSTANCES],
) -> (u64, u64) {
    for cycle in 0..3 {
        let first_idea = 6 + cycle * 2;
        let second_idea = first_idea + 1;

        let e = ideas[first_idea].encrypt_block_u64(ab ^ cd);
        let f = ideas[second_idea].encrypt_block_u64(cd ^ e);
        ab = f;
        cd = e;
    }

    (ab, cd)
}

#[inline(always)]
fn decrypt_bridge_cycles(
    mut ab: u64,
    mut cd: u64,
    ideas: &[Idea128Primitive; IDEA_INSTANCES],
) -> (u64, u64) {
    for cycle in (0..3).rev() {
        let first_idea = 6 + cycle * 2;
        let second_idea = first_idea + 1;

        let e = cd;
        let f = ab;
        let previous_cd = ideas[second_idea].decrypt_block_u64(f) ^ e;
        let previous_ab = ideas[first_idea].decrypt_block_u64(e) ^ previous_cd;
        ab = previous_ab;
        cd = previous_cd;
    }

    (ab, cd)
}

macro_rules! idea128_round {
    ($x1:ident, $x2:ident, $x3:ident, $x4:ident, $subkeys:expr, $offset:expr) => {{
        let y1 = mul($x1, $subkeys[$offset]);
        let y2 = mul($x2, $subkeys[$offset + 1]);
        let y3 = add($x3, $subkeys[$offset + 2]);
        let y4 = add($x4, $subkeys[$offset + 3]);
        let kk = mul($subkeys[$offset + 4], y1 ^ y3);
        let t1 = mul($subkeys[$offset + 5], add(kk, y2 ^ y4));
        let t2 = add(kk, t1);

        $x1 = y3 ^ t1;
        $x2 = y4 ^ t2;
        $x3 = y1 ^ t1;
        $x4 = y2 ^ t2;
    }};
}

macro_rules! idea128_round_pair {
    (
        $a1:ident, $a2:ident, $a3:ident, $a4:ident, $first_subkeys:expr,
        $b1:ident, $b2:ident, $b3:ident, $b4:ident, $second_subkeys:expr,
        $offset:expr
    ) => {{
        let ay1 = mul($a1, $first_subkeys[$offset]);
        let by1 = mul($b1, $second_subkeys[$offset]);
        let ay2 = mul($a2, $first_subkeys[$offset + 1]);
        let by2 = mul($b2, $second_subkeys[$offset + 1]);
        let ay3 = add($a3, $first_subkeys[$offset + 2]);
        let by3 = add($b3, $second_subkeys[$offset + 2]);
        let ay4 = add($a4, $first_subkeys[$offset + 3]);
        let by4 = add($b4, $second_subkeys[$offset + 3]);
        let akk = mul($first_subkeys[$offset + 4], ay1 ^ ay3);
        let bkk = mul($second_subkeys[$offset + 4], by1 ^ by3);
        let at1 = mul($first_subkeys[$offset + 5], add(akk, ay2 ^ ay4));
        let bt1 = mul($second_subkeys[$offset + 5], add(bkk, by2 ^ by4));
        let at2 = add(akk, at1);
        let bt2 = add(bkk, bt1);

        $a1 = ay3 ^ at1;
        $b1 = by3 ^ bt1;
        $a2 = ay4 ^ at2;
        $b2 = by4 ^ bt2;
        $a3 = ay1 ^ at1;
        $b3 = by1 ^ bt1;
        $a4 = ay2 ^ at2;
        $b4 = by2 ^ bt2;
    }};
}

#[inline(always)]
fn cipher_pair(pair: (u32, u32), subkeys: &[u16; IDEA_SUBKEYS]) -> (u32, u32) {
    let mut x1 = (pair.0 >> 16) as u16;
    let mut x2 = pair.0 as u16;
    let mut x3 = (pair.1 >> 16) as u16;
    let mut x4 = pair.1 as u16;

    idea128_round!(x1, x2, x3, x4, subkeys, 0);
    idea128_round!(x1, x2, x3, x4, subkeys, 6);
    idea128_round!(x1, x2, x3, x4, subkeys, 12);
    idea128_round!(x1, x2, x3, x4, subkeys, 18);
    idea128_round!(x1, x2, x3, x4, subkeys, 24);
    idea128_round!(x1, x2, x3, x4, subkeys, 30);
    idea128_round!(x1, x2, x3, x4, subkeys, 36);
    idea128_round!(x1, x2, x3, x4, subkeys, 42);

    let y1 = mul(x1, subkeys[48]);
    let y2 = mul(x2, subkeys[49]);
    let y3 = add(x3, subkeys[50]);
    let y4 = add(x4, subkeys[51]);

    (
        (u32::from(y1) << 16) | u32::from(y2),
        (u32::from(y3) << 16) | u32::from(y4),
    )
}

#[inline(always)]
fn cipher_pair_pair(
    first_pair: (u32, u32),
    first_subkeys: &[u16; IDEA_SUBKEYS],
    second_pair: (u32, u32),
    second_subkeys: &[u16; IDEA_SUBKEYS],
) -> ((u32, u32), (u32, u32)) {
    let mut a1 = (first_pair.0 >> 16) as u16;
    let mut a2 = first_pair.0 as u16;
    let mut a3 = (first_pair.1 >> 16) as u16;
    let mut a4 = first_pair.1 as u16;

    let mut b1 = (second_pair.0 >> 16) as u16;
    let mut b2 = second_pair.0 as u16;
    let mut b3 = (second_pair.1 >> 16) as u16;
    let mut b4 = second_pair.1 as u16;

    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        0
    );
    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        6
    );
    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        12
    );
    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        18
    );
    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        24
    );
    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        30
    );
    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        36
    );
    idea128_round_pair!(
        a1,
        a2,
        a3,
        a4,
        first_subkeys,
        b1,
        b2,
        b3,
        b4,
        second_subkeys,
        42
    );

    let ay1 = mul(a1, first_subkeys[48]);
    let by1 = mul(b1, second_subkeys[48]);
    let ay2 = mul(a2, first_subkeys[49]);
    let by2 = mul(b2, second_subkeys[49]);
    let ay3 = add(a3, first_subkeys[50]);
    let by3 = add(b3, second_subkeys[50]);
    let ay4 = add(a4, first_subkeys[51]);
    let by4 = add(b4, second_subkeys[51]);

    (
        (
            (u32::from(ay1) << 16) | u32::from(ay2),
            (u32::from(ay3) << 16) | u32::from(ay4),
        ),
        (
            (u32::from(by1) << 16) | u32::from(by2),
            (u32::from(by3) << 16) | u32::from(by4),
        ),
    )
}

fn generate_decryption_subkeys(encryption_subkeys: &[u16; IDEA_SUBKEYS]) -> [u16; IDEA_SUBKEYS] {
    let mut decryption_subkeys = [0; IDEA_SUBKEYS];

    for transform in 0..=IDEA_ROUNDS {
        let source = transform_start(transform);
        let target = transform_start(IDEA_ROUNDS - transform);

        decryption_subkeys[target] = mul_inv(encryption_subkeys[source]);
        decryption_subkeys[target + 1] = mul_inv(encryption_subkeys[source + 1]);
        decryption_subkeys[target + 2] = add_inv(encryption_subkeys[source + 2]);
        decryption_subkeys[target + 3] = add_inv(encryption_subkeys[source + 3]);
    }

    for round in 0..IDEA_ROUNDS {
        let target = (IDEA_ROUNDS - 1 - round) * 6;
        let source = round * 6;
        decryption_subkeys[target + 4] = encryption_subkeys[source + 4];
        decryption_subkeys[target + 5] = encryption_subkeys[source + 5];
    }

    decryption_subkeys
}

fn transform_start(transform: usize) -> usize {
    if transform == IDEA_ROUNDS {
        IDEA_ROUNDS * 6
    } else {
        transform * 6
    }
}

#[inline(always)]
fn add(left: u16, right: u16) -> u16 {
    left.wrapping_add(right)
}

#[inline(always)]
fn add_inv(value: u16) -> u16 {
    0u16.wrapping_sub(value)
}

#[inline(always)]
fn mul(left: u16, right: u16) -> u16 {
    if left == 0 {
        return (MODULO - i32::from(right)) as u16;
    }

    if right == 0 {
        return (MODULO - i32::from(left)) as u16;
    }

    let product = u32::from(left) * u32::from(right);
    let low = (product & 0xffff) as i32;
    let high = (product >> 16) as i32;
    let mut result = low - high;

    if result <= 0 {
        result += MODULO;
    }

    result as u16
}

fn mul_inv(value: u16) -> u16 {
    if value == 0 {
        return 0;
    }

    let mut high = MODULO;
    let mut low = i32::from(value);
    let mut high_coefficient = 0;
    let mut low_coefficient = 1;

    while low != 0 {
        let quotient = high / low;
        let remainder = high % low;

        high = low;
        low = remainder;

        let next_coefficient = high_coefficient - quotient * low_coefficient;
        high_coefficient = low_coefficient;
        low_coefficient = next_coefficient;
    }

    high_coefficient.rem_euclid(MODULO) as u16
}

fn split_128_bit_block(block: [u8; BLOCK_SIZE]) -> (u32, u32, u32, u32) {
    (
        u32::from_be_bytes(block[0..4].try_into().expect("fixed-size slice")),
        u32::from_be_bytes(block[4..8].try_into().expect("fixed-size slice")),
        u32::from_be_bytes(block[8..12].try_into().expect("fixed-size slice")),
        u32::from_be_bytes(block[12..16].try_into().expect("fixed-size slice")),
    )
}

fn join_128_bit_block(a: u32, b: u32, c: u32, d: u32) -> [u8; BLOCK_SIZE] {
    let mut block = [0; BLOCK_SIZE];
    block[0..4].copy_from_slice(&a.to_be_bytes());
    block[4..8].copy_from_slice(&b.to_be_bytes());
    block[8..12].copy_from_slice(&c.to_be_bytes());
    block[12..16].copy_from_slice(&d.to_be_bytes());
    block
}

#[inline(always)]
fn join_pair(left: u32, right: u32) -> u64 {
    (u64::from(left) << 32) | u64::from(right)
}

#[inline(always)]
fn split_pair(pair: u64) -> (u32, u32) {
    ((pair >> 32) as u32, pair as u32)
}

#[inline(always)]
fn pair_to_u64(pair: (u32, u32)) -> u64 {
    join_pair(pair.0, pair.1)
}

#[inline(always)]
fn ctr_counter_block(counter: u128) -> [u8; BLOCK_SIZE] {
    counter.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit},
    };
    use rand::{RngCore, rngs::OsRng};
    use std::env;
    use std::fs;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    const BENCH_DEFAULT_FILE_SIZE: usize = 100 * 1024 * 1024;
    const BENCH_DEFAULT_THREADS: usize = 8;
    const ECB_BENCH_THREADS_ENV: &str = "IDEA128_ECB_BENCH_THREADS";
    const ECB_BENCH_FILE_SIZE_BYTES_ENV: &str = "IDEA128_ECB_BENCH_FILE_SIZE_BYTES";
    const CTR_BENCH_THREADS_ENV: &str = "IDEA128_CTR_BENCH_THREADS";
    const CTR_BENCH_FILE_SIZE_BYTES_ENV: &str = "IDEA128_CTR_BENCH_FILE_SIZE_BYTES";
    const CBC_BENCH_THREADS_ENV: &str = "IDEA128_CBC_BENCH_THREADS";
    const CBC_BENCH_FILE_SIZE_BYTES_ENV: &str = "IDEA128_CBC_BENCH_FILE_SIZE_BYTES";
    const AES256_GCM_BENCH_THREADS_ENV: &str = "AES256_GCM_BENCH_THREADS";
    const AES256_GCM_BENCH_FILE_SIZE_BYTES_ENV: &str = "AES256_GCM_BENCH_FILE_SIZE_BYTES";
    const BLOCK: [u8; BLOCK_SIZE] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const FILE_HEADER_MAGIC: [u8; 8] = *b"I128FILE";
    const FILE_HEADER_MODE_INDEX: usize = FILE_HEADER_MAGIC.len();
    const FILE_HEADER_PADDING_INDEX: usize = FILE_HEADER_MODE_INDEX + 1;
    const FILE_HEADER_NONCE_START: usize = FILE_HEADER_PADDING_INDEX + 1;
    const FILE_HEADER_IV_START: usize = FILE_HEADER_NONCE_START + IDEA128_MESSAGE_NONCE_BYTES;
    const FILE_HEADER_CIPHERTEXT_START: usize = FILE_HEADER_IV_START + BLOCK_SIZE;
    const ORIGINAL_IDEA_SAMPLE_SUBKEYS: [u16; IDEA_SUBKEYS] = [
        1, 2, 3, 4, 5, 6, 7, 8, 1024, 1536, 2048, 2560, 3072, 3584, 4096, 512, 16, 20, 24, 28, 32,
        4, 8, 12, 10240, 12288, 14336, 16384, 2048, 4096, 6144, 8192, 112, 128, 16, 32, 48, 64, 80,
        96, 0, 8192, 16384, 24576, 32768, 40960, 49152, 57345, 128, 192, 256, 320,
    ];
    const ORIGINAL_IDEA_SAMPLE_DECRYPTION_SUBKEYS: [u16; IDEA_SUBKEYS] = [
        65025, 43350, 65280, 65216, 49152, 57345, 65533, 21843, 32768, 24576, 0, 8192, 42326,
        64513, 65456, 65440, 16, 32, 21835, 65529, 65424, 65408, 2048, 4096, 13101, 43686, 51200,
        49152, 8, 12, 19115, 53834, 65504, 65532, 16, 20, 43670, 28069, 61440, 65024, 2048, 2560,
        18725, 57345, 64512, 64000, 5, 6, 1, 32769, 65533, 65532,
    ];

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Idea128FileMode {
        Ecb = 1,
        Cbc = 2,
        Ctr = 3,
    }

    impl Idea128FileMode {
        fn from_byte(byte: u8) -> Self {
            match byte {
                1 => Self::Ecb,
                2 => Self::Cbc,
                3 => Self::Ctr,
                _ => panic!("invalid IDEA-128 test file mode: {byte}"),
            }
        }

        fn label(self) -> &'static str {
            match self {
                Self::Ecb => "ecb",
                Self::Cbc => "cbc",
                Self::Ctr => "ctr",
            }
        }
    }

    fn original_idea_key_schedule(user_key: [u16; 8]) -> [u16; IDEA_SUBKEYS] {
        let mut key = 0u128;
        for word in user_key {
            key = (key << 16) | u128::from(word);
        }

        let mut subkeys = [0; IDEA_SUBKEYS];
        let mut produced = 0;

        while produced < IDEA_SUBKEYS {
            for word_index in 0..8 {
                if produced == IDEA_SUBKEYS {
                    break;
                }

                let shift = 112 - 16 * word_index;
                subkeys[produced] = (key >> shift) as u16;
                produced += 1;
            }

            key = key.rotate_left(25);
        }

        subkeys
    }

    fn encrypt_block_like_algorithm_summary(
        idea: &Idea128,
        plaintext: [u8; BLOCK_SIZE],
    ) -> [u8; BLOCK_SIZE] {
        let p0 = (u128::from_be_bytes(plaintext) ^ idea.initial_xor_key).to_be_bytes();
        let (mut a, mut b, mut c, mut d) = split_128_bit_block(p0);

        (a, b) = idea.ideas[0].encrypt_pair((a, b));
        (c, d) = idea.ideas[1].encrypt_pair((c, d));
        (a, c) = idea.ideas[2].encrypt_pair((a, c));
        (b, d) = idea.ideas[3].encrypt_pair((b, d));
        (a, d) = idea.ideas[4].encrypt_pair((a, d));
        (b, c) = idea.ideas[5].encrypt_pair((b, c));

        let mut ab = join_pair(a, b);
        let mut cd = join_pair(c, d);

        for i in [6, 8, 10] {
            let e = idea.ideas[i].encrypt_block_u64(ab ^ cd);
            let f = idea.ideas[i + 1].encrypt_block_u64(cd ^ e);
            ab = f;
            cd = e;
        }

        ((u128::from(ab) << 64) | u128::from(cd))
            .wrapping_add(idea.final_sum_key)
            .to_be_bytes()
    }

    fn decrypt_block_like_algorithm_summary(
        idea: &Idea128,
        ciphertext: [u8; BLOCK_SIZE],
    ) -> [u8; BLOCK_SIZE] {
        let state = u128::from_be_bytes(ciphertext).wrapping_sub(idea.final_sum_key);
        let mut ab = (state >> 64) as u64;
        let mut cd = state as u64;

        for i in [10, 8, 6] {
            let e = cd;
            let f = ab;
            let cd_old = idea.ideas[i + 1].decrypt_block_u64(f) ^ e;
            let ab_old = idea.ideas[i].decrypt_block_u64(e) ^ cd_old;
            ab = ab_old;
            cd = cd_old;
        }

        let (mut a, mut b) = split_pair(ab);
        let (mut c, mut d) = split_pair(cd);

        (a, d) = idea.ideas[4].decrypt_pair((a, d));
        (b, c) = idea.ideas[5].decrypt_pair((b, c));
        (a, c) = idea.ideas[2].decrypt_pair((a, c));
        (b, d) = idea.ideas[3].decrypt_pair((b, d));
        (a, b) = idea.ideas[0].decrypt_pair((a, b));
        (c, d) = idea.ideas[1].decrypt_pair((c, d));

        (u128::from_be_bytes(join_128_bit_block(a, b, c, d)) ^ idea.initial_xor_key).to_be_bytes()
    }

    #[test]
    fn encrypts_and_decrypts_128_bit_blocks_for_all_key_sizes() {
        for (key_size, key) in [
            (Idea128KeySize::Bits128, vec![0x11; 16]),
            (Idea128KeySize::Bits256, vec![0x22; 32]),
            (Idea128KeySize::Bits384, vec![0x33; 48]),
            (Idea128KeySize::Bits512, vec![0x44; 64]),
        ] {
            let idea = Idea128::new(&key, key_size).unwrap();
            let ciphertext = idea.encrypt_block_bytes(BLOCK);
            let decrypted = idea.decrypt_block_bytes(ciphertext);

            assert_ne!(ciphertext, BLOCK);
            assert_eq!(decrypted, BLOCK);
            assert_eq!(idea.key_size(), key_size);
        }
    }

    #[test]
    fn block_cipher_matches_algorithm_summary_sections_12_and_13() {
        for (key_size, key, nonce, block) in [
            (
                Idea128KeySize::Bits128,
                vec![0x10; 16],
                [0x01; IDEA128_MESSAGE_NONCE_BYTES],
                BLOCK,
            ),
            (
                Idea128KeySize::Bits256,
                vec![0x20; 32],
                [0x02; IDEA128_MESSAGE_NONCE_BYTES],
                [
                    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33,
                    0x22, 0x11, 0x00,
                ],
            ),
            (
                Idea128KeySize::Bits384,
                vec![0x30; 48],
                [0x03; IDEA128_MESSAGE_NONCE_BYTES],
                [0x42; BLOCK_SIZE],
            ),
            (
                Idea128KeySize::Bits512,
                vec![0x40; 64],
                [0x04; IDEA128_MESSAGE_NONCE_BYTES],
                [0xa5; BLOCK_SIZE],
            ),
        ] {
            let idea = Idea128::new_with_nonce(&key, key_size, nonce).unwrap();

            let summary_ciphertext = encrypt_block_like_algorithm_summary(&idea, block);
            assert_eq!(summary_ciphertext, idea.encrypt_block_bytes(block));

            let summary_plaintext = decrypt_block_like_algorithm_summary(&idea, summary_ciphertext);
            assert_eq!(summary_plaintext, block);
            assert_eq!(
                summary_plaintext,
                idea.decrypt_block_bytes(summary_ciphertext)
            );
        }
    }

    #[test]
    fn internal_idea_matches_original_proposal_sample_vector() {
        let user_key = [1, 2, 3, 4, 5, 6, 7, 8];
        let encryption_subkeys = original_idea_key_schedule(user_key);
        assert_eq!(encryption_subkeys, ORIGINAL_IDEA_SAMPLE_SUBKEYS);

        let ciphertext = cipher_pair((0x0000_0001, 0x0002_0003), &encryption_subkeys);
        assert_eq!(ciphertext, (0x3ffb_311b, 0x0a44_067b));

        let decryption_subkeys = generate_decryption_subkeys(&encryption_subkeys);
        assert_eq!(decryption_subkeys, ORIGINAL_IDEA_SAMPLE_DECRYPTION_SUBKEYS);

        let decrypted = cipher_pair(ciphertext, &decryption_subkeys);
        assert_eq!(decrypted, (0x0000_0001, 0x0002_0003));
    }

    #[test]
    fn encrypts_and_decrypts_multiple_blocks() {
        let key = [0x5a; 32];
        let idea = Idea128::new(&key, Idea128KeySize::Bits256).unwrap();
        let blocks = [
            BLOCK,
            [
                0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11, 0x00,
            ],
            [0x42; BLOCK_SIZE],
        ];

        let ciphertext = idea.encrypt_blocks(&blocks);
        let decrypted = idea.decrypt_blocks(&ciphertext);

        assert_ne!(ciphertext, blocks);
        assert_eq!(decrypted, blocks);
    }

    #[test]
    fn same_key_derives_the_same_ciphertext() {
        let key = [0x77; 64];
        let first = Idea128::new(&key, Idea128KeySize::Bits512).unwrap();
        let second = Idea128::new(&key, Idea128KeySize::Bits512).unwrap();

        assert_eq!(
            first.encrypt_block_bytes(BLOCK),
            second.encrypt_block_bytes(BLOCK)
        );
    }

    #[test]
    fn different_keys_change_the_ciphertext() {
        let first = Idea128::new(&[0x10; 32], Idea128KeySize::Bits256).unwrap();
        let second = Idea128::new(&[0x20; 32], Idea128KeySize::Bits256).unwrap();

        assert_ne!(
            first.encrypt_block_bytes(BLOCK),
            second.encrypt_block_bytes(BLOCK)
        );
    }

    #[test]
    fn rejects_key_lengths_that_do_not_match_the_declared_size() {
        let error = Idea128::new(&[0; 31], Idea128KeySize::Bits256)
            .expect_err("31 bytes cannot be used as a 256-bit IDEA-128 key");

        assert!(matches!(
            error,
            Idea128Error::InvalidUserKeyLength {
                expected: 32,
                actual: 31
            }
        ));
    }

    #[test]
    fn derives_twelve_independent_idea_instances_and_a_sum_key() {
        let material = derive_material(&[0xa5; 32], Idea128KeySize::Bits256, &[0x5c; 32]).unwrap();

        for left in 0..IDEA_INSTANCES {
            for right in left + 1..IDEA_INSTANCES {
                assert_ne!(
                    material.instance_subkeys[left],
                    material.instance_subkeys[right]
                );
            }
        }

        assert_ne!(material.initial_xor_key, 0);
        assert_ne!(material.final_sum_key, 0);
        assert_ne!(material.counter_high, 0);
        assert_ne!(material.counter_low_start, 0);
    }

    #[test]
    fn key_sizes_use_distinct_hkdf_sha512_domains() {
        let expected_seed_lengths = [
            (Idea128KeySize::Bits128, 64),
            (Idea128KeySize::Bits256, 128),
            (Idea128KeySize::Bits384, 256),
            (Idea128KeySize::Bits512, 512),
        ];

        for (key_size, expected_seed_length) in expected_seed_lengths {
            assert_eq!(key_size.hkdf_output_bytes(), expected_seed_length);
            assert_eq!(
                &hkdf_info(key_size)[HKDF_DIGEST_BYTES..],
                &key_size.bits().to_be_bytes()
            );
        }

        for (left, _) in expected_seed_lengths {
            for (right, _) in expected_seed_lengths {
                if left == right {
                    continue;
                }

                assert_ne!(hkdf_salt(left), hkdf_salt(right));
                assert_ne!(hkdf_info(left), hkdf_info(right));
            }
        }
    }

    #[test]
    fn different_message_nonces_change_the_derived_material() {
        let key = [0x3d; 32];
        let first_nonce = [0x10; IDEA128_MESSAGE_NONCE_BYTES];
        let second_nonce = [0x20; IDEA128_MESSAGE_NONCE_BYTES];
        let first = Idea128::new_with_nonce(&key, Idea128KeySize::Bits256, first_nonce).unwrap();
        let second = Idea128::new_with_nonce(&key, Idea128KeySize::Bits256, second_nonce).unwrap();

        assert_eq!(first.message_nonce(), first_nonce);
        assert_ne!(first.initial_xor_key(), second.initial_xor_key());
        assert_ne!(first.counter_high(), second.counter_high());
        assert_ne!(first.counter_low_start(), second.counter_low_start());
        assert_ne!(
            first.encrypt_block_bytes(BLOCK),
            second.encrypt_block_bytes(BLOCK)
        );
    }

    #[test]
    fn parallel_bytes_match_sequential_blocks() {
        let key = [0x24; 32];
        let idea = Idea128::new(&key, Idea128KeySize::Bits256).unwrap();
        let plaintext: Vec<u8> = (0..4096)
            .map(|index| ((index * 37 + index / 11 + 0xa5) & 0xff) as u8)
            .collect();
        let sequential_blocks: Vec<[u8; BLOCK_SIZE]> = plaintext
            .chunks_exact(BLOCK_SIZE)
            .map(|chunk| chunk.try_into().expect("fixed-size slice"))
            .collect();
        let sequential_ciphertext: Vec<u8> = idea
            .encrypt_blocks(&sequential_blocks)
            .into_iter()
            .flatten()
            .collect();

        let parallel_ciphertext = idea.encrypt_bytes_parallel(&plaintext, 8);
        let decrypted = idea.decrypt_bytes_parallel(&parallel_ciphertext, 8);

        assert_eq!(parallel_ciphertext, sequential_ciphertext);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn ctr_encrypts_and_decrypts_arbitrary_length_bytes() {
        let key = [0x7c; 32];
        let idea = Idea128::new(&key, Idea128KeySize::Bits256).unwrap();
        let plaintext: Vec<u8> = (0..4099)
            .map(|index| ((index * 41 + index / 7 + 0x3b) & 0xff) as u8)
            .collect();

        let ciphertext = idea.encrypt_ctr_bytes_parallel(&plaintext, 8);
        let decrypted = idea.decrypt_ctr_bytes_parallel(&ciphertext, 8);
        let shifted_counter_ciphertext = idea.apply_ctr_bytes_parallel(&plaintext, 1, 8);

        assert_eq!(ciphertext.len(), plaintext.len());
        assert_ne!(ciphertext, plaintext);
        assert_ne!(ciphertext, shifted_counter_ciphertext);
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn ctr_parallel_matches_single_thread() {
        let key = [0x19; 48];
        let idea = Idea128::new(&key, Idea128KeySize::Bits384).unwrap();
        let plaintext: Vec<u8> = (0..65579)
            .map(|index| ((index * 23 + index / 17 + 0xc1) & 0xff) as u8)
            .collect();

        let single_thread = idea.encrypt_ctr_bytes_parallel(&plaintext, 1);
        let parallel = idea.encrypt_ctr_bytes_parallel(&plaintext, 8);

        assert_eq!(parallel, single_thread);
        assert_eq!(idea.decrypt_ctr_bytes_parallel(&parallel, 8), plaintext);
    }

    #[test]
    fn ctr_counter_carries_from_low_half_into_high_half() {
        let key = [0x4e; 32];
        let mut idea = Idea128::new(&key, Idea128KeySize::Bits256).unwrap();
        idea.counter_high = 0x0123_4567_89ab_cdef;
        idea.counter_low_start = u64::MAX - 1;
        let plaintext = vec![0; BLOCK_SIZE * 3];

        let ciphertext = idea.encrypt_ctr_bytes_parallel(&plaintext, 1);

        let expected_counters = [
            0x0123_4567_89ab_cdef_ffff_ffff_ffff_fffe_u128,
            0x0123_4567_89ab_cdef_ffff_ffff_ffff_ffff_u128,
            0x0123_4567_89ab_cdf0_0000_0000_0000_0000_u128,
        ];
        let expected: Vec<u8> = expected_counters
            .into_iter()
            .flat_map(|counter| idea.encrypt_block_bytes(ctr_counter_block(counter)))
            .collect();

        assert_eq!(ciphertext, expected);
    }

    #[test]
    fn ctr_counter_wraps_from_u128_max_back_to_zero() {
        let key = [0x6b; 32];
        let mut idea = Idea128::new(&key, Idea128KeySize::Bits256).unwrap();
        idea.counter_high = u64::MAX;
        idea.counter_low_start = u64::MAX;
        let plaintext = vec![0; BLOCK_SIZE * 2];

        let ciphertext = idea.encrypt_ctr_bytes_parallel(&plaintext, 1);

        let expected: Vec<u8> = [u128::MAX, 0]
            .into_iter()
            .flat_map(|counter| idea.encrypt_block_bytes(ctr_counter_block(counter)))
            .collect();

        assert_eq!(ciphertext, expected);
    }

    #[test]
    fn file_padding_uses_random_bytes_instead_of_zero_bytes() {
        let plaintext = [0x42];
        let (first_padded, first_padding_bytes) = random_pad_to_block_multiple(&plaintext);
        let (second_padded, second_padding_bytes) = random_pad_to_block_multiple(&plaintext);

        assert_eq!(first_padding_bytes, 15);
        assert_eq!(second_padding_bytes, 15);
        assert_eq!(
            remove_trailing_padding(first_padded.clone(), first_padding_bytes),
            plaintext
        );
        assert_eq!(
            remove_trailing_padding(second_padded.clone(), second_padding_bytes),
            plaintext
        );
        assert_ne!(&first_padded[1..], [0; 15]);
        assert_ne!(&second_padded[1..], [0; 15]);
        assert_ne!(&first_padded[1..], &second_padded[1..]);
    }

    #[test]
    fn file_modes_encrypt_and_decrypt_non_block_multiple_file() {
        const FILE_SIZE: usize = 65_537;
        const MAX_THREADS: usize = 8;

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir();
        let input = directory.join(format!("idea128-nonblock-{suffix}.bin"));
        let decrypted = directory.join(format!("idea128-nonblock-{suffix}.out"));
        let key = [0x91; 32];
        let plaintext_source: Vec<u8> = (0..FILE_SIZE)
            .map(|index| ((index * 31 + index / 9 + 0x57) & 0xff) as u8)
            .collect();

        fs::write(&input, &plaintext_source).unwrap();
        let plaintext = fs::read(&input).unwrap();
        assert_ne!(plaintext.len() % BLOCK_SIZE, 0);

        for mode in [
            Idea128FileMode::Ecb,
            Idea128FileMode::Cbc,
            Idea128FileMode::Ctr,
        ] {
            let encrypted =
                directory.join(format!("idea128-nonblock-{}-{suffix}.enc", mode.label()));
            let payload = encrypt_file_payload_for_test(mode, &key, &plaintext, MAX_THREADS);
            fs::write(&encrypted, &payload).unwrap();

            let encrypted_bytes = fs::read(&encrypted).unwrap();
            let padding_bytes = encrypted_bytes[FILE_HEADER_PADDING_INDEX];
            let expected_padding = if mode == Idea128FileMode::Ctr {
                0
            } else {
                (BLOCK_SIZE - plaintext.len() % BLOCK_SIZE) as u8
            };
            assert_eq!(padding_bytes, expected_padding);

            let decrypted_plaintext =
                decrypt_file_payload_for_test(&key, &encrypted_bytes, MAX_THREADS);
            fs::write(&decrypted, &decrypted_plaintext).unwrap();

            assert_eq!(decrypted_plaintext, plaintext);
            assert_ne!(
                &encrypted_bytes[FILE_HEADER_CIPHERTEXT_START..],
                plaintext.as_slice()
            );

            let _ = fs::remove_file(encrypted);
        }

        let _ = fs::remove_file(input);
        let _ = fs::remove_file(decrypted);
    }

    fn block_mode_bench_file_size_from_env_or_default(name: &str, default: usize) -> usize {
        let file_size = positive_usize_from_env_or_default(name, default);

        assert_eq!(
            file_size % BLOCK_SIZE,
            0,
            "{name} must be a multiple of {BLOCK_SIZE} bytes for this block mode"
        );

        file_size
    }

    fn positive_usize_from_env_or_default(name: &str, default: usize) -> usize {
        let Ok(value) = env::var(name) else {
            return default;
        };

        let parsed = value
            .parse::<usize>()
            .unwrap_or_else(|_| panic!("{name} must be a positive integer"));

        assert!(parsed > 0, "{name} must be greater than zero");

        parsed
    }

    #[test]
    #[ignore = "ECB performance test that creates and processes a 100 MiB random-content file with IDEA-128"]
    fn idea128_ecb_encrypts_and_decrypts_100mb_random_file_parallel() {
        let file_size = block_mode_bench_file_size_from_env_or_default(
            ECB_BENCH_FILE_SIZE_BYTES_ENV,
            BENCH_DEFAULT_FILE_SIZE,
        );
        let max_threads =
            positive_usize_from_env_or_default(ECB_BENCH_THREADS_ENV, BENCH_DEFAULT_THREADS);

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir();
        let input = directory.join(format!("idea128-parallel-{file_size}-bytes-{suffix}.bin"));
        let encrypted = directory.join(format!("idea128-parallel-{file_size}-bytes-{suffix}.enc"));
        let decrypted = directory.join(format!("idea128-parallel-{file_size}-bytes-{suffix}.out"));

        let plaintext_source: Vec<u8> = (0..file_size)
            .map(|index| ((index * 29 + index / 13 + 0x6d) & 0xff) as u8)
            .collect();

        let write_input_start = Instant::now();
        fs::write(&input, &plaintext_source).unwrap();
        let write_input_elapsed = write_input_start.elapsed();

        let read_input_start = Instant::now();
        let plaintext = fs::read(&input).unwrap();
        let read_input_elapsed = read_input_start.elapsed();
        assert_eq!(plaintext.len(), file_size);
        assert_eq!(plaintext.len() % BLOCK_SIZE, 0);

        let key = [0x26; 32];

        let encrypt_start = Instant::now();
        let encrypted_payload =
            encrypt_file_payload_for_test(Idea128FileMode::Ecb, &key, &plaintext, max_threads);
        let encrypt_elapsed = encrypt_start.elapsed();

        let write_ciphertext_start = Instant::now();
        fs::write(&encrypted, &encrypted_payload).unwrap();
        let write_ciphertext_elapsed = write_ciphertext_start.elapsed();

        let read_ciphertext_start = Instant::now();
        let encrypted_bytes = fs::read(&encrypted).unwrap();
        let read_ciphertext_elapsed = read_ciphertext_start.elapsed();
        assert_eq!(
            encrypted_bytes.len(),
            FILE_HEADER_CIPHERTEXT_START + file_size
        );
        assert_eq!(
            &encrypted_bytes[..FILE_HEADER_MAGIC.len()],
            FILE_HEADER_MAGIC
        );
        assert_eq!(
            encrypted_bytes[FILE_HEADER_MODE_INDEX],
            Idea128FileMode::Ecb as u8
        );
        assert_eq!(encrypted_bytes[FILE_HEADER_PADDING_INDEX], 0);

        let decrypt_start = Instant::now();
        let decrypted_plaintext =
            decrypt_file_payload_for_test(&key, &encrypted_bytes, max_threads);
        let decrypt_elapsed = decrypt_start.elapsed();

        let write_decrypted_start = Instant::now();
        fs::write(&decrypted, &decrypted_plaintext).unwrap();
        let write_decrypted_elapsed = write_decrypted_start.elapsed();

        assert_ne!(
            &encrypted_bytes[FILE_HEADER_CIPHERTEXT_START..],
            plaintext.as_slice()
        );
        assert_eq!(decrypted_plaintext, plaintext);

        let mib = file_size as f64 / (1024.0 * 1024.0);
        println!("IDEA-128 ECB random-content file performance");
        println!("key size        : 256 bits");
        println!("message nonce   : 256 random bits");
        println!("threads         : {max_threads}");
        println!("threads env     : {ECB_BENCH_THREADS_ENV}={max_threads}");
        println!("file header     : {FILE_HEADER_CIPHERTEXT_START} bytes");
        println!("file size       : {file_size} bytes ({mib:.2} MiB)");
        println!("file size env   : {ECB_BENCH_FILE_SIZE_BYTES_ENV}={file_size}");
        println!(
            "write input     : {:.3}s",
            write_input_elapsed.as_secs_f64()
        );
        println!("read input      : {:.3}s", read_input_elapsed.as_secs_f64());
        println!(
            "encrypt         : {:.3}s ({:.2} MiB/s)",
            encrypt_elapsed.as_secs_f64(),
            mib / encrypt_elapsed.as_secs_f64()
        );
        println!(
            "write ciphertext: {:.3}s",
            write_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "read ciphertext : {:.3}s",
            read_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "decrypt         : {:.3}s ({:.2} MiB/s)",
            decrypt_elapsed.as_secs_f64(),
            mib / decrypt_elapsed.as_secs_f64()
        );
        println!(
            "write decrypted : {:.3}s",
            write_decrypted_elapsed.as_secs_f64()
        );

        let _ = fs::remove_file(input);
        let _ = fs::remove_file(encrypted);
        let _ = fs::remove_file(decrypted);
    }

    #[test]
    #[ignore = "CTR performance test that creates and processes a 100 MiB random-content file with IDEA-128"]
    fn idea128_ctr_encrypts_and_decrypts_100mb_random_file_parallel() {
        let file_size = positive_usize_from_env_or_default(
            CTR_BENCH_FILE_SIZE_BYTES_ENV,
            BENCH_DEFAULT_FILE_SIZE,
        );
        let max_threads =
            positive_usize_from_env_or_default(CTR_BENCH_THREADS_ENV, BENCH_DEFAULT_THREADS);

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir();
        let input = directory.join(format!("idea128-ctr-{file_size}-bytes-{suffix}.bin"));
        let encrypted = directory.join(format!("idea128-ctr-{file_size}-bytes-{suffix}.enc"));
        let decrypted = directory.join(format!("idea128-ctr-{file_size}-bytes-{suffix}.out"));

        let plaintext_source: Vec<u8> = (0..file_size)
            .map(|index| ((index * 29 + index / 13 + 0x6d) & 0xff) as u8)
            .collect();

        let write_input_start = Instant::now();
        fs::write(&input, &plaintext_source).unwrap();
        let write_input_elapsed = write_input_start.elapsed();

        let read_input_start = Instant::now();
        let plaintext = fs::read(&input).unwrap();
        let read_input_elapsed = read_input_start.elapsed();
        assert_eq!(plaintext.len(), file_size);

        let key = [0x26; 32];

        let encrypt_start = Instant::now();
        let encrypted_payload =
            encrypt_file_payload_for_test(Idea128FileMode::Ctr, &key, &plaintext, max_threads);
        let encrypt_elapsed = encrypt_start.elapsed();

        let write_ciphertext_start = Instant::now();
        fs::write(&encrypted, &encrypted_payload).unwrap();
        let write_ciphertext_elapsed = write_ciphertext_start.elapsed();

        let read_ciphertext_start = Instant::now();
        let encrypted_bytes = fs::read(&encrypted).unwrap();
        let read_ciphertext_elapsed = read_ciphertext_start.elapsed();
        assert_eq!(
            encrypted_bytes.len(),
            FILE_HEADER_CIPHERTEXT_START + file_size
        );
        assert_eq!(
            &encrypted_bytes[..FILE_HEADER_MAGIC.len()],
            FILE_HEADER_MAGIC
        );
        assert_eq!(
            encrypted_bytes[FILE_HEADER_MODE_INDEX],
            Idea128FileMode::Ctr as u8
        );
        assert_eq!(encrypted_bytes[FILE_HEADER_PADDING_INDEX], 0);
        assert_eq!(
            &encrypted_bytes[FILE_HEADER_IV_START..FILE_HEADER_IV_START + BLOCK_SIZE],
            [0; BLOCK_SIZE]
        );

        let decrypt_start = Instant::now();
        let decrypted_plaintext =
            decrypt_file_payload_for_test(&key, &encrypted_bytes, max_threads);
        let decrypt_elapsed = decrypt_start.elapsed();

        let write_decrypted_start = Instant::now();
        fs::write(&decrypted, &decrypted_plaintext).unwrap();
        let write_decrypted_elapsed = write_decrypted_start.elapsed();

        assert_ne!(
            &encrypted_bytes[FILE_HEADER_CIPHERTEXT_START..],
            plaintext.as_slice()
        );
        assert_eq!(decrypted_plaintext, plaintext);

        let mib = file_size as f64 / (1024.0 * 1024.0);
        println!("IDEA-128 CTR random-content file performance");
        println!("key size        : 256 bits");
        println!("message nonce   : 256 random bits");
        println!("threads         : {max_threads}");
        println!("threads env     : {CTR_BENCH_THREADS_ENV}={max_threads}");
        println!("file header     : {FILE_HEADER_CIPHERTEXT_START} bytes");
        println!("counter start   : 128 bits derived from key || nonce");
        println!("counter step    : +1 modulo 2^128");
        println!("file size       : {file_size} bytes ({mib:.2} MiB)");
        println!("file size env   : {CTR_BENCH_FILE_SIZE_BYTES_ENV}={file_size}");
        println!(
            "write input     : {:.3}s",
            write_input_elapsed.as_secs_f64()
        );
        println!("read input      : {:.3}s", read_input_elapsed.as_secs_f64());
        println!(
            "encrypt CTR     : {:.3}s ({:.2} MiB/s)",
            encrypt_elapsed.as_secs_f64(),
            mib / encrypt_elapsed.as_secs_f64()
        );
        println!(
            "write ciphertext: {:.3}s",
            write_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "read ciphertext : {:.3}s",
            read_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "decrypt CTR     : {:.3}s ({:.2} MiB/s)",
            decrypt_elapsed.as_secs_f64(),
            mib / decrypt_elapsed.as_secs_f64()
        );
        println!(
            "write decrypted : {:.3}s",
            write_decrypted_elapsed.as_secs_f64()
        );

        let _ = fs::remove_file(input);
        let _ = fs::remove_file(encrypted);
        let _ = fs::remove_file(decrypted);
    }

    #[test]
    #[ignore = "CBC performance test that creates and processes a 100 MiB random-content file with IDEA-128"]
    fn idea128_cbc_encrypts_and_decrypts_100mb_random_file() {
        let file_size = block_mode_bench_file_size_from_env_or_default(
            CBC_BENCH_FILE_SIZE_BYTES_ENV,
            BENCH_DEFAULT_FILE_SIZE,
        );
        let max_threads =
            positive_usize_from_env_or_default(CBC_BENCH_THREADS_ENV, BENCH_DEFAULT_THREADS);

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir();
        let input = directory.join(format!("idea128-cbc-{file_size}-bytes-{suffix}.bin"));
        let encrypted = directory.join(format!("idea128-cbc-{file_size}-bytes-{suffix}.enc"));
        let decrypted = directory.join(format!("idea128-cbc-{file_size}-bytes-{suffix}.out"));

        let plaintext_source: Vec<u8> = (0..file_size)
            .map(|index| ((index * 29 + index / 13 + 0x6d) & 0xff) as u8)
            .collect();

        let write_input_start = Instant::now();
        fs::write(&input, &plaintext_source).unwrap();
        let write_input_elapsed = write_input_start.elapsed();

        let read_input_start = Instant::now();
        let plaintext = fs::read(&input).unwrap();
        let read_input_elapsed = read_input_start.elapsed();
        assert_eq!(plaintext.len(), file_size);
        assert_eq!(plaintext.len() % BLOCK_SIZE, 0);

        let key = [0x26; 32];

        let encrypt_start = Instant::now();
        let encrypted_payload =
            encrypt_file_payload_for_test(Idea128FileMode::Cbc, &key, &plaintext, max_threads);
        let encrypt_elapsed = encrypt_start.elapsed();

        let write_ciphertext_start = Instant::now();
        fs::write(&encrypted, &encrypted_payload).unwrap();
        let write_ciphertext_elapsed = write_ciphertext_start.elapsed();

        let read_ciphertext_start = Instant::now();
        let encrypted_bytes = fs::read(&encrypted).unwrap();
        let read_ciphertext_elapsed = read_ciphertext_start.elapsed();
        assert_eq!(
            encrypted_bytes.len(),
            FILE_HEADER_CIPHERTEXT_START + file_size
        );
        assert_eq!(
            &encrypted_bytes[..FILE_HEADER_MAGIC.len()],
            FILE_HEADER_MAGIC
        );
        assert_eq!(
            encrypted_bytes[FILE_HEADER_MODE_INDEX],
            Idea128FileMode::Cbc as u8
        );
        assert_eq!(encrypted_bytes[FILE_HEADER_PADDING_INDEX], 0);
        assert_ne!(
            &encrypted_bytes[FILE_HEADER_IV_START..FILE_HEADER_IV_START + BLOCK_SIZE],
            [0; BLOCK_SIZE]
        );

        let decrypt_start = Instant::now();
        let decrypted_plaintext =
            decrypt_file_payload_for_test(&key, &encrypted_bytes, max_threads);
        let decrypt_elapsed = decrypt_start.elapsed();

        let write_decrypted_start = Instant::now();
        fs::write(&decrypted, &decrypted_plaintext).unwrap();
        let write_decrypted_elapsed = write_decrypted_start.elapsed();

        assert_ne!(
            &encrypted_bytes[FILE_HEADER_CIPHERTEXT_START..],
            plaintext.as_slice()
        );
        assert_eq!(decrypted_plaintext, plaintext);

        let mib = file_size as f64 / (1024.0 * 1024.0);
        println!("IDEA-128 CBC random-content file performance");
        println!("key size        : 256 bits");
        println!("message nonce   : 256 random bits");
        println!("threads         : {max_threads} requested; CBC chain is sequential");
        println!("threads env     : {CBC_BENCH_THREADS_ENV}={max_threads}");
        println!("intra-block     : 2-lane IDEA first phase");
        println!("file header     : {FILE_HEADER_CIPHERTEXT_START} bytes");
        println!("file size       : {file_size} bytes ({mib:.2} MiB)");
        println!("file size env   : {CBC_BENCH_FILE_SIZE_BYTES_ENV}={file_size}");
        println!("iv size         : {BLOCK_SIZE} bytes");
        println!(
            "write input     : {:.3}s",
            write_input_elapsed.as_secs_f64()
        );
        println!("read input      : {:.3}s", read_input_elapsed.as_secs_f64());
        println!(
            "encrypt CBC     : {:.3}s ({:.2} MiB/s)",
            encrypt_elapsed.as_secs_f64(),
            mib / encrypt_elapsed.as_secs_f64()
        );
        println!(
            "write ciphertext: {:.3}s",
            write_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "read ciphertext : {:.3}s",
            read_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "decrypt CBC     : {:.3}s ({:.2} MiB/s)",
            decrypt_elapsed.as_secs_f64(),
            mib / decrypt_elapsed.as_secs_f64()
        );
        println!(
            "write decrypted : {:.3}s",
            write_decrypted_elapsed.as_secs_f64()
        );

        let _ = fs::remove_file(input);
        let _ = fs::remove_file(encrypted);
        let _ = fs::remove_file(decrypted);
    }

    #[test]
    #[ignore = "AES-256-GCM comparison test that creates and processes a 100 MiB random-content file"]
    fn aes256_gcm_encrypts_and_decrypts_100mb_random_file() {
        const AES256_KEY_BYTES: usize = 32;
        const AES_GCM_NONCE_BYTES: usize = 12;
        const AES_GCM_TAG_BYTES: usize = 16;

        let file_size = positive_usize_from_env_or_default(
            AES256_GCM_BENCH_FILE_SIZE_BYTES_ENV,
            BENCH_DEFAULT_FILE_SIZE,
        );
        let max_threads =
            positive_usize_from_env_or_default(AES256_GCM_BENCH_THREADS_ENV, BENCH_DEFAULT_THREADS);

        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir();
        let input = directory.join(format!("aes256-gcm-{file_size}-bytes-{suffix}.bin"));
        let encrypted = directory.join(format!("aes256-gcm-{file_size}-bytes-{suffix}.enc"));
        let decrypted = directory.join(format!("aes256-gcm-{file_size}-bytes-{suffix}.out"));

        let plaintext_source: Vec<u8> = (0..file_size)
            .map(|index| ((index * 29 + index / 13 + 0x6d) & 0xff) as u8)
            .collect();

        let mut key = [0; AES256_KEY_BYTES];
        OsRng.fill_bytes(&mut key);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();

        let mut nonce_bytes = [0; AES_GCM_NONCE_BYTES];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let write_input_start = Instant::now();
        fs::write(&input, &plaintext_source).unwrap();
        let write_input_elapsed = write_input_start.elapsed();

        let read_input_start = Instant::now();
        let plaintext = fs::read(&input).unwrap();
        let read_input_elapsed = read_input_start.elapsed();
        assert_eq!(plaintext.len(), file_size);

        let encrypt_start = Instant::now();
        let ciphertext = cipher.encrypt(nonce, plaintext.as_slice()).unwrap();
        let encrypt_elapsed = encrypt_start.elapsed();

        let mut encrypted_payload = Vec::with_capacity(AES_GCM_NONCE_BYTES + ciphertext.len());
        encrypted_payload.extend_from_slice(&nonce_bytes);
        encrypted_payload.extend_from_slice(&ciphertext);

        let write_ciphertext_start = Instant::now();
        fs::write(&encrypted, &encrypted_payload).unwrap();
        let write_ciphertext_elapsed = write_ciphertext_start.elapsed();

        let read_ciphertext_start = Instant::now();
        let encrypted_bytes = fs::read(&encrypted).unwrap();
        let read_ciphertext_elapsed = read_ciphertext_start.elapsed();
        assert_eq!(
            encrypted_bytes.len(),
            AES_GCM_NONCE_BYTES + file_size + AES_GCM_TAG_BYTES
        );

        let stored_nonce = Nonce::from_slice(&encrypted_bytes[..AES_GCM_NONCE_BYTES]);
        let stored_ciphertext = &encrypted_bytes[AES_GCM_NONCE_BYTES..];

        let decrypt_start = Instant::now();
        let decrypted_plaintext = cipher.decrypt(stored_nonce, stored_ciphertext).unwrap();
        let decrypt_elapsed = decrypt_start.elapsed();

        let write_decrypted_start = Instant::now();
        fs::write(&decrypted, &decrypted_plaintext).unwrap();
        let write_decrypted_elapsed = write_decrypted_start.elapsed();

        assert_eq!(ciphertext.len(), file_size + AES_GCM_TAG_BYTES);
        assert_ne!(&ciphertext[..file_size], plaintext.as_slice());
        assert_eq!(decrypted_plaintext, plaintext);

        let mib = file_size as f64 / (1024.0 * 1024.0);
        println!("AES-256-GCM random-content file performance");
        println!("key size        : 256 bits");
        println!("threads         : {max_threads} requested; AES-GCM call is single operation");
        println!("threads env     : {AES256_GCM_BENCH_THREADS_ENV}={max_threads}");
        println!("nonce size      : {AES_GCM_NONCE_BYTES} bytes");
        println!("tag size        : {AES_GCM_TAG_BYTES} bytes");
        println!("file size       : {file_size} bytes ({mib:.2} MiB)");
        println!("file size env   : {AES256_GCM_BENCH_FILE_SIZE_BYTES_ENV}={file_size}");
        println!(
            "write input     : {:.3}s",
            write_input_elapsed.as_secs_f64()
        );
        println!("read input      : {:.3}s", read_input_elapsed.as_secs_f64());
        println!(
            "encrypt GCM     : {:.3}s ({:.2} MiB/s)",
            encrypt_elapsed.as_secs_f64(),
            mib / encrypt_elapsed.as_secs_f64()
        );
        println!(
            "write ciphertext: {:.3}s",
            write_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "read ciphertext : {:.3}s",
            read_ciphertext_elapsed.as_secs_f64()
        );
        println!(
            "decrypt GCM     : {:.3}s ({:.2} MiB/s)",
            decrypt_elapsed.as_secs_f64(),
            mib / decrypt_elapsed.as_secs_f64()
        );
        println!(
            "write decrypted : {:.3}s",
            write_decrypted_elapsed.as_secs_f64()
        );

        let _ = fs::remove_file(input);
        let _ = fs::remove_file(encrypted);
        let _ = fs::remove_file(decrypted);
    }

    fn encrypt_file_payload_for_test(
        mode: Idea128FileMode,
        key: &[u8; 32],
        plaintext: &[u8],
        max_threads: usize,
    ) -> Vec<u8> {
        let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
        OsRng.fill_bytes(&mut message_nonce);

        let mut iv = [0; BLOCK_SIZE];
        if mode == Idea128FileMode::Cbc {
            OsRng.fill_bytes(&mut iv);
        }

        let idea = Idea128::new_with_nonce(key, Idea128KeySize::Bits256, message_nonce).unwrap();
        let (ciphertext, padding_bytes) = match mode {
            Idea128FileMode::Ecb => {
                let (padded_plaintext, padding_bytes) = random_pad_to_block_multiple(plaintext);
                (
                    idea.encrypt_bytes_parallel(&padded_plaintext, max_threads),
                    padding_bytes,
                )
            }
            Idea128FileMode::Cbc => {
                let (padded_plaintext, padding_bytes) = random_pad_to_block_multiple(plaintext);
                (
                    encrypt_cbc_bytes(&idea, &padded_plaintext, iv),
                    padding_bytes,
                )
            }
            Idea128FileMode::Ctr => (idea.encrypt_ctr_bytes_parallel(plaintext, max_threads), 0),
        };

        let mut payload = Vec::with_capacity(FILE_HEADER_CIPHERTEXT_START + ciphertext.len());
        payload.extend_from_slice(&FILE_HEADER_MAGIC);
        payload.push(mode as u8);
        payload.push(padding_bytes);
        payload.extend_from_slice(&message_nonce);
        payload.extend_from_slice(&iv);
        payload.extend_from_slice(&ciphertext);
        payload
    }

    fn decrypt_file_payload_for_test(
        key: &[u8; 32],
        payload: &[u8],
        max_threads: usize,
    ) -> Vec<u8> {
        assert!(payload.len() >= FILE_HEADER_CIPHERTEXT_START);
        assert_eq!(&payload[..FILE_HEADER_MAGIC.len()], FILE_HEADER_MAGIC);

        let mode = Idea128FileMode::from_byte(payload[FILE_HEADER_MODE_INDEX]);
        let padding_bytes = payload[FILE_HEADER_PADDING_INDEX];
        let mut message_nonce = [0; IDEA128_MESSAGE_NONCE_BYTES];
        message_nonce.copy_from_slice(
            &payload
                [FILE_HEADER_NONCE_START..FILE_HEADER_NONCE_START + IDEA128_MESSAGE_NONCE_BYTES],
        );
        let mut iv = [0; BLOCK_SIZE];
        iv.copy_from_slice(&payload[FILE_HEADER_IV_START..FILE_HEADER_IV_START + BLOCK_SIZE]);
        let ciphertext = &payload[FILE_HEADER_CIPHERTEXT_START..];

        let idea = Idea128::new_with_nonce(key, Idea128KeySize::Bits256, message_nonce).unwrap();
        match mode {
            Idea128FileMode::Ecb => {
                assert_eq!(ciphertext.len() % BLOCK_SIZE, 0);
                remove_trailing_padding(
                    idea.decrypt_bytes_parallel(ciphertext, max_threads),
                    padding_bytes,
                )
            }
            Idea128FileMode::Cbc => {
                assert_eq!(ciphertext.len() % BLOCK_SIZE, 0);
                remove_trailing_padding(decrypt_cbc_bytes(&idea, ciphertext, iv), padding_bytes)
            }
            Idea128FileMode::Ctr => {
                assert_eq!(padding_bytes, 0);
                idea.decrypt_ctr_bytes_parallel(ciphertext, max_threads)
            }
        }
    }

    fn random_pad_to_block_multiple(input: &[u8]) -> (Vec<u8>, u8) {
        let padding_bytes = (BLOCK_SIZE - input.len() % BLOCK_SIZE) % BLOCK_SIZE;
        let mut padded = Vec::with_capacity(input.len() + padding_bytes);
        padded.extend_from_slice(input);

        if padding_bytes > 0 {
            let mut random_padding = vec![0; padding_bytes];
            OsRng.fill_bytes(&mut random_padding);
            padded.extend_from_slice(&random_padding);
        }

        (padded, padding_bytes as u8)
    }

    fn remove_trailing_padding(mut plaintext: Vec<u8>, padding_bytes: u8) -> Vec<u8> {
        let padding_len = usize::from(padding_bytes);
        assert!(padding_len < BLOCK_SIZE);
        assert!(padding_len <= plaintext.len());

        if padding_len > 0 {
            plaintext.truncate(plaintext.len() - padding_len);
        }

        plaintext
    }

    fn encrypt_cbc_bytes(idea: &Idea128, plaintext: &[u8], iv: [u8; BLOCK_SIZE]) -> Vec<u8> {
        assert_eq!(plaintext.len() % BLOCK_SIZE, 0);

        let mut previous = iv;
        let mut ciphertext = Vec::with_capacity(plaintext.len());

        for chunk in plaintext.chunks_exact(BLOCK_SIZE) {
            let mut block = [0; BLOCK_SIZE];
            block.copy_from_slice(chunk);

            for (byte, previous_byte) in block.iter_mut().zip(previous) {
                *byte ^= previous_byte;
            }

            let encrypted = idea.encrypt_block_bytes(block);
            ciphertext.extend_from_slice(&encrypted);
            previous = encrypted;
        }

        ciphertext
    }

    fn decrypt_cbc_bytes(idea: &Idea128, ciphertext: &[u8], iv: [u8; BLOCK_SIZE]) -> Vec<u8> {
        assert_eq!(ciphertext.len() % BLOCK_SIZE, 0);

        let mut previous = iv;
        let mut plaintext = Vec::with_capacity(ciphertext.len());

        for chunk in ciphertext.chunks_exact(BLOCK_SIZE) {
            let mut ciphertext_block = [0; BLOCK_SIZE];
            ciphertext_block.copy_from_slice(chunk);

            let mut decrypted = idea.decrypt_block_bytes(ciphertext_block);
            for (byte, previous_byte) in decrypted.iter_mut().zip(previous) {
                *byte ^= previous_byte;
            }

            plaintext.extend_from_slice(&decrypted);
            previous = ciphertext_block;
        }

        plaintext
    }
}
