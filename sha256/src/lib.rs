//! SHA-256, for hashing many whole messages and Merkle nodes in a row.
//!
//! In an SP1 guest, most of the cost of a hash is the code around the SHA-256 precompile, not the
//! precompile itself. The general [`sha2`] API pays it on every call: it buffers the input, builds
//! the padding, and turns each hash into bytes and back. [`Hasher`] skips that work, since it only
//! hashes whole messages and pairs of hashes. Use [`sha2`] to hash a message piece by piece.
//!
//! There are two backends with the same API. SP1 guests call the precompile directly. Everything
//! else, including RISC Zero guests, uses [`sha2`]. The target picks the backend, so a caller
//! cannot choose the wrong one.
//!
//! The backends must always agree, or a guest would prove a different result from the one its
//! native run gives. The tests here run the SP1 backend natively, with the precompile replaced by a
//! software version. The `sha256-check` example runs it in a guest with the real one.
//!
//! [`sha2`]: https://docs.rs/sha2

#[cfg(any(test, not(all(target_os = "zkvm", target_vendor = "succinct"))))]
mod native;
#[cfg(any(test, all(target_os = "zkvm", target_vendor = "succinct")))]
#[cfg_attr(
    test,
    expect(unreachable_pub, reason = "only SP1 guests export this backend")
)]
mod sp1;

#[cfg(not(all(target_os = "zkvm", target_vendor = "succinct")))]
pub use native::{Digest, Hasher};
#[cfg(all(target_os = "zkvm", target_vendor = "succinct"))]
pub use sp1::{Digest, Hasher};

#[cfg(test)]
mod tests {
    use proptest::{array::uniform32, collection::vec, prelude::*};

    use crate::{native, sp1};

    /// Checks that both backends give the same single and double hash.
    fn assert_backends_agree(message: &[u8]) {
        let len = message.len();
        let offset = message.as_ptr().addr() % 8;
        let (mut native, mut sp1) = (native::Hasher::new(), sp1::Hasher::new());
        assert_eq!(
            sp1.hash(message).to_bytes(),
            native.hash(message).to_bytes(),
            "single, len={len} offset={offset}"
        );
        assert_eq!(
            sp1.double_hash(message).to_bytes(),
            native.double_hash(message).to_bytes(),
            "double, len={len} offset={offset}"
        );
    }

    /// The SP1 backend reads whole words, so its path depends on the length and on where the
    /// message starts in a word. This covers every pair of the two, over all the padding cases.
    #[test]
    fn every_length_and_alignment_agrees() {
        let bytes: Vec<u8> = (0..210u8).map(|i| i.wrapping_mul(151) ^ 0x5a).collect();
        for offset in 0..8 {
            for len in 0..=200 {
                assert_backends_agree(&bytes[offset..offset + len]);
            }
        }
    }

    /// The first two are the FIPS 180 examples for one and two blocks. The last is the header of
    /// Bitcoin's genesis block, whose double hash is the block hash.
    #[test]
    fn matches_fixed_vectors() {
        let genesis_header = hex::decode(concat!(
            "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12",
            "b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
        ))
        .unwrap();
        let single: [(&[u8], &str); 2] = [
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ];
        for (message, expected) in single {
            let hash = native::Hasher::new().hash(message).to_bytes();
            assert_eq!(hex::encode(hash), expected);
            let hash = sp1::Hasher::new().hash(message).to_bytes();
            assert_eq!(hex::encode(hash), expected);
        }

        let expected = "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000";
        let hash = native::Hasher::new()
            .double_hash(&genesis_header)
            .to_bytes();
        assert_eq!(hex::encode(hash), expected);
        let hash = sp1::Hasher::new().double_hash(&genesis_header).to_bytes();
        assert_eq!(hex::encode(hash), expected);
    }

    proptest! {
        #[test]
        fn long_messages_agree(bytes in vec(any::<u8>(), 8..5_000), offset in 0usize..8) {
            assert_backends_agree(&bytes[offset..]);
        }

        /// A pair must hash like its concatenation. One hasher is used for many hashes, so nothing
        /// may carry over from one call to the next either.
        #[test]
        fn pairs_hash_like_messages_in_a_reused_hasher(
            pairs in vec((uniform32(any::<u8>()), uniform32(any::<u8>())), 1..8),
        ) {
            let (mut native, mut sp1) = (native::Hasher::new(), sp1::Hasher::new());
            for (left, right) in pairs {
                let message = [left, right].concat();
                let single = native.hash(&message).to_bytes();
                let double = native.double_hash(&message).to_bytes();

                prop_assert_eq!(native.hash_pair(&left.into(), &right.into()).to_bytes(), single);
                prop_assert_eq!(
                    native.double_hash_pair(&left.into(), &right.into()).to_bytes(),
                    double
                );
                prop_assert_eq!(sp1.hash_pair(&left.into(), &right.into()).to_bytes(), single);
                prop_assert_eq!(
                    sp1.double_hash_pair(&left.into(), &right.into()).to_bytes(),
                    double
                );
                prop_assert_eq!(sp1.hash(&message).to_bytes(), single);
                prop_assert_eq!(sp1.double_hash(&message).to_bytes(), double);
            }
        }

        #[test]
        fn digests_keep_their_bytes(bytes in uniform32(any::<u8>())) {
            prop_assert_eq!(native::Digest::from(bytes).to_bytes(), bytes);
            prop_assert_eq!(sp1::Digest::from(bytes).to_bytes(), bytes);
        }
    }
}
