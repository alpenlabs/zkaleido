//! The two gnark encodings, and reading values out of them.
//!
//! gnark and `bls12_381` share the same point encoding, with the flags in the top three bits.

use bls12_381::Scalar;

use crate::{
    error::{BufferLengthError, InvalidScalarError, SerializationError},
    types::{
        constant::{
            G1_COMPRESSED_SIZE, G1_UNCOMPRESSED_SIZE, G2_COMPRESSED_SIZE, G2_UNCOMPRESSED_SIZE,
        },
        g1::SAffineG1,
        g2::SAffineG2,
    },
};

/// Which of the two gnark point encodings a byte string uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    Compressed,
    Uncompressed,
}

impl Encoding {
    pub(crate) const fn g1_size(self) -> usize {
        match self {
            Self::Compressed => G1_COMPRESSED_SIZE,
            Self::Uncompressed => G1_UNCOMPRESSED_SIZE,
        }
    }

    pub(crate) const fn g2_size(self) -> usize {
        match self {
            Self::Compressed => G2_COMPRESSED_SIZE,
            Self::Uncompressed => G2_UNCOMPRESSED_SIZE,
        }
    }
}

/// Reads fixed-size fields off the front of a buffer whose length was checked.
#[derive(Debug)]
pub(crate) struct Reader<'a> {
    context: &'static str,
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// `context` names the value being read in length errors.
    pub(crate) fn new(context: &'static str, bytes: &'a [u8]) -> Self {
        Self {
            context,
            rest: bytes,
        }
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8], SerializationError> {
        let (head, rest) = self.rest.split_at_checked(len).ok_or(BufferLengthError {
            context: self.context,
            expected: len,
            actual: self.rest.len(),
        })?;
        self.rest = rest;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], SerializationError> {
        Ok(to_array(self.bytes(N)?, self.context)?)
    }

    pub(crate) fn g1(&mut self, encoding: Encoding) -> Result<SAffineG1, SerializationError> {
        SAffineG1::from_bytes(self.bytes(encoding.g1_size())?, encoding)
    }

    pub(crate) fn g2(&mut self, encoding: Encoding) -> Result<SAffineG2, SerializationError> {
        SAffineG2::from_bytes(self.bytes(encoding.g2_size())?, encoding)
    }

    /// The bytes not read yet.
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.rest
    }
}

/// Checks that `bytes` is exactly `expected` long.
pub(crate) fn check_len(
    bytes: &[u8],
    expected: usize,
    context: &'static str,
) -> Result<(), SerializationError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(BufferLengthError {
            context,
            expected,
            actual: bytes.len(),
        }
        .into())
    }
}

pub(crate) fn to_array<const N: usize>(
    bytes: &[u8],
    context: &'static str,
) -> Result<[u8; N], BufferLengthError> {
    bytes.try_into().map_err(|_| BufferLengthError {
        context,
        expected: N,
        actual: bytes.len(),
    })
}

/// Parses a canonical big-endian scalar. `bls12_381` itself uses little-endian.
pub(crate) fn scalar_from_be_bytes(mut bytes: [u8; 32]) -> Result<Scalar, SerializationError> {
    bytes.reverse();
    Option::from(Scalar::from_bytes(&bytes)).ok_or(InvalidScalarError.into())
}
