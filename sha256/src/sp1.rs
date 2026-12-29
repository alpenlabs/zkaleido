//! The SP1 backend, on top of the SHA-256 precompile.
//!
//! Every line here runs for each 64-byte block of input, so compare cycle counts before and after
//! any change.

use core::array;

#[cfg(not(test))]
use precompile::{syscall_sha256_compress, syscall_sha256_extend};
#[cfg(test)]
use software::{syscall_sha256_compress, syscall_sha256_extend};

// Before SP1 6, the precompile took 32-bit words. A guest for it would still link, but hash
// wrongly.
#[cfg(all(not(test), not(target_pointer_width = "64")))]
compile_error!("the SP1 backend needs SP1 6 or later, which has 64-bit guests");

/// A SHA-256 state or hash. The precompile takes each 32-bit word in a `u64`.
type State = [u64; 8];

/// A message schedule: the 16 words of a block, and the 48 words derived from them.
type Schedule = [u64; 64];

const BLOCK_SIZE: usize = 64;
const WORD_SIZE: usize = size_of::<u64>();

const INITIAL_STATE: State = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// The first word of the padding: a 1 bit, then zeros.
const PADDING_START: u64 = 0x8000_0000;

/// The schedule of the padding block after a 64-byte message. It is the same for every such
/// message.
static PAIR_PADDING: Schedule = {
    let mut schedule = [0; 64];
    schedule[0] = PADDING_START;
    schedule[15] = 2 * 256;
    extend(schedule)
};

#[cfg(not(test))]
mod precompile {
    use super::{Schedule, State};

    // `sp1-zkvm` defines these in the guest binary.
    unsafe extern "C" {
        /// Fills in the last 48 words of `schedule` from the first 16.
        pub(super) fn syscall_sha256_extend(schedule: *mut Schedule);
        /// Runs the compression function on `state`. It only reads `schedule`.
        pub(super) fn syscall_sha256_compress(schedule: *mut Schedule, state: *mut State);
    }
}

/// A SHA-256 hash, single or double.
///
/// It stays in the precompile's format, since most hashes only go into another hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Digest(State);

impl Digest {
    /// Returns the hash as bytes, in the order SHA-256 outputs them.
    pub fn to_bytes(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        for (chunk, word) in bytes.as_chunks_mut().0.iter_mut().zip(self.0) {
            *chunk = (word as u32).to_be_bytes();
        }
        bytes
    }
}

impl From<[u8; 32]> for Digest {
    fn from(bytes: [u8; 32]) -> Self {
        let words = bytes.as_chunks().0;
        Self(array::from_fn(|i| u32::from_be_bytes(words[i]).into()))
    }
}

/// Computes SHA-256 hashes. Reuse one for many hashes, since creating one clears its
/// buffers.
#[derive(Debug)]
pub struct Hasher {
    /// The schedule of a message block.
    message: Schedule,
    /// The schedule of the second SHA-256 of a double hash. Its input is always one hash, so the
    /// padding words are set once.
    outer: Schedule,
}

impl Hasher {
    /// Creates a hasher.
    pub fn new() -> Self {
        let mut outer = [0; 64];
        outer[8] = PADDING_START;
        outer[15] = 256;
        Self {
            message: [0; 64],
            outer,
        }
    }

    /// Returns `SHA256(message)`.
    pub fn hash(&mut self, message: &[u8]) -> Digest {
        Digest(self.hash_message(message))
    }

    /// Returns `SHA256(left || right)`, a common way to build a Merkle node.
    #[inline(always)]
    pub fn hash_pair(&mut self, left: &Digest, right: &Digest) -> Digest {
        Digest(self.hash_words(left, right))
    }

    /// Returns `SHA256(SHA256(message))`.
    pub fn double_hash(&mut self, message: &[u8]) -> Digest {
        let inner = self.hash_message(message);
        self.hash_state(&inner)
    }

    /// Returns `SHA256(SHA256(left || right))`, which is how Bitcoin builds a Merkle node.
    #[inline(always)]
    pub fn double_hash_pair(&mut self, left: &Digest, right: &Digest) -> Digest {
        let inner = self.hash_words(left, right);
        self.hash_state(&inner)
    }

    #[inline(always)]
    fn hash_message(&mut self, message: &[u8]) -> State {
        // SAFETY: any bit pattern is a valid `u64`.
        let (prefix, words, suffix) = unsafe { message.align_to::<u64>() };
        assert!(prefix.len() < WORD_SIZE, "the words must be aligned");

        let mut state = INITIAL_STATE;
        let (blocks, rest) = words.as_chunks::<8>();

        // What is left after the full blocks: up to 7 words, plus fewer than 8 bytes on each side.
        let mut tail = Tail::default();
        if prefix.is_empty() {
            for block in blocks {
                self.compress(&mut state, block.iter().map(|&word| u64::from_le(word)));
            }
            for &word in rest {
                tail.push_word(u64::from_le(word));
            }
        } else {
            // Each output word joins the end of one aligned word to the start of the next.
            let low_bits = 8 * prefix.len() as u32;
            let mut carry = 0;
            for (i, &byte) in prefix.iter().enumerate() {
                carry |= u64::from(byte) << (8 * i);
            }
            let mut join = |word: u64| {
                let word = u64::from_le(word);
                let joined = carry | (word << low_bits);
                carry = word >> (64 - low_bits);
                joined
            };
            for block in blocks {
                self.compress(&mut state, block.iter().map(|&word| join(word)));
            }
            for &word in rest {
                tail.push_word(join(word));
            }
            tail.push_bytes(&carry.to_le_bytes()[..prefix.len()]);
        }
        tail.push_bytes(suffix);

        let bit_len = 8 * message.len() as u64;
        for block in tail.pad(bit_len) {
            self.compress(&mut state, block.iter().copied());
        }
        state
    }

    #[inline(always)]
    fn hash_words(&mut self, left: &Digest, right: &Digest) -> State {
        self.message[..8].copy_from_slice(&left.0);
        self.message[8..16].copy_from_slice(&right.0);
        let mut state = INITIAL_STATE;
        // SAFETY: the pointers are to live values of the right type, and the precompile only reads
        // the schedule in `syscall_sha256_compress`, so `PAIR_PADDING` is not written.
        unsafe {
            syscall_sha256_extend(&mut self.message);
            syscall_sha256_compress(&mut self.message, &mut state);
            syscall_sha256_compress((&raw const PAIR_PADDING).cast_mut(), &mut state);
        }
        state
    }

    /// Runs one message block, given as 8 little-endian words.
    #[inline(always)]
    fn compress(&mut self, state: &mut State, block: impl Iterator<Item = u64>) {
        for (pair, word) in self.message.as_chunks_mut::<2>().0.iter_mut().zip(block) {
            *pair = to_be_words(word);
        }
        // SAFETY: both pointers are to live values of the right type.
        unsafe {
            syscall_sha256_extend(&mut self.message);
            syscall_sha256_compress(&mut self.message, state);
        }
    }

    /// Runs the second SHA-256 of a double hash, on the result of the first.
    #[inline(always)]
    fn hash_state(&mut self, inner: &State) -> Digest {
        self.outer[..8].copy_from_slice(inner);
        let mut state = INITIAL_STATE;
        // SAFETY: both pointers are to live values of the right type.
        unsafe {
            syscall_sha256_extend(&mut self.outer);
            syscall_sha256_compress(&mut self.outer, &mut state);
        }
        Digest(state)
    }
}

/// The end of a message, which does not fill a block yet.
///
/// Words hold the bytes in little-endian order. Unused bytes are zero.
#[derive(Debug, Default)]
struct Tail {
    words: [u64; 16],
    len: usize,
}

impl Tail {
    /// Appends 8 bytes. Must come before any [`Self::push_bytes`], so that it starts a new word.
    #[inline(always)]
    fn push_word(&mut self, word: u64) {
        self.words[self.len / WORD_SIZE] = word;
        self.len += WORD_SIZE;
    }

    #[inline(always)]
    fn push_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.words[self.len / WORD_SIZE] |= u64::from(byte) << (8 * (self.len % WORD_SIZE));
            self.len += 1;
        }
    }

    /// Adds the padding and returns the one or two blocks this makes. `bit_len` is the length of
    /// the whole message.
    #[inline(always)]
    fn pad(&mut self, bit_len: u64) -> &[[u64; 8]] {
        // The padding is at least a 0x80 byte and the 8-byte length.
        let block_count = (self.len + 1 + WORD_SIZE).div_ceil(BLOCK_SIZE);
        self.push_bytes(&[0x80]);
        self.words[8 * block_count - 1] = bit_len.swap_bytes();
        &self.words.as_chunks().0[..block_count]
    }
}

/// Splits 8 bytes, given as a little-endian word, into two big-endian 32-bit words.
///
/// The target has no byte swap instruction. Swapping both halves at once takes half the work.
#[inline(always)]
const fn to_be_words(word: u64) -> [u64; 2] {
    let word = ((word & 0x00ff_00ff_00ff_00ff) << 8) | ((word >> 8) & 0x00ff_00ff_00ff_00ff);
    let word = ((word & 0x0000_ffff_0000_ffff) << 16) | ((word >> 16) & 0x0000_ffff_0000_ffff);
    [word & 0xffff_ffff, word >> 32]
}

/// Fills in the last 48 words of `schedule` from the first 16. The guest only runs this at compile
/// time.
const fn extend(mut schedule: Schedule) -> Schedule {
    let mut i = 16;
    while i < 64 {
        let w15 = schedule[i - 15] as u32;
        let w2 = schedule[i - 2] as u32;
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        schedule[i] = (schedule[i - 16] as u32)
            .wrapping_add(s0)
            .wrapping_add(schedule[i - 7] as u32)
            .wrapping_add(s1) as u64;
        i += 1;
    }
    schedule
}

/// Software versions of the precompile, so that tests can run this backend natively.
#[cfg(test)]
mod software {
    use sha2::compress256;

    use super::{Schedule, State, extend};

    pub(super) unsafe fn syscall_sha256_extend(schedule: *mut Schedule) {
        // SAFETY: the caller passes a pointer to a live value.
        unsafe { *schedule = extend(*schedule) }
    }

    pub(super) unsafe fn syscall_sha256_compress(schedule: *mut Schedule, state: *mut State) {
        // SAFETY: the caller passes pointers to live values.
        let (schedule, state) = unsafe { (*schedule, &mut *state) };
        // `sha2` derives its own schedule, so check that the caller passed the full one.
        assert_eq!(schedule, extend(schedule), "the schedule is not extended");

        let to_u32 = |word: u64| u32::try_from(word).expect("words are 32 bits");
        let mut block = [0; 64];
        for (chunk, word) in block.as_chunks_mut().0.iter_mut().zip(schedule) {
            *chunk = to_u32(word).to_be_bytes();
        }
        let mut words = state.map(to_u32);
        compress256(&mut words, &[block.into()]);
        *state = words.map(u64::from);
    }
}
