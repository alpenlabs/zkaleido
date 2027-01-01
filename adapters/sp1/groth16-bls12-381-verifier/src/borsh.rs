//! Borsh support, with the same structure as in `zkaleido-sp1-groth16-verifier`.
//!
//! Points are written uncompressed and validated when read back.

use std::io;

use borsh::{BorshDeserialize, BorshSerialize};

use crate::{
    types::{
        constant::{G1_UNCOMPRESSED_SIZE, G2_UNCOMPRESSED_SIZE, VK_HASH_PREFIX_LENGTH},
        encoding::Encoding,
        g1::SAffineG1,
        g2::SAffineG2,
        proof::Groth16Bls12381Proof,
        vk::{Groth16G1, Groth16G2, Groth16VerifyingKey, k_from_slice},
    },
    verifier::SP1Groth16Bls12381Verifier,
};

impl BorshSerialize for SAffineG1 {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&self.0.to_uncompressed())
    }
}

impl BorshDeserialize for SAffineG1 {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let mut bytes = [0; G1_UNCOMPRESSED_SIZE];
        reader.read_exact(&mut bytes)?;
        Self::from_bytes(&bytes, Encoding::Uncompressed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

impl BorshSerialize for SAffineG2 {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        writer.write_all(&self.0.to_uncompressed())
    }
}

impl BorshDeserialize for SAffineG2 {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let mut bytes = [0; G2_UNCOMPRESSED_SIZE];
        reader.read_exact(&mut bytes)?;
        Self::from_bytes(&bytes, Encoding::Uncompressed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

impl BorshSerialize for Groth16Bls12381Proof {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.ar.serialize(writer)?;
        self.krs.serialize(writer)?;
        self.bs.serialize(writer)
    }
}

impl BorshDeserialize for Groth16Bls12381Proof {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let ar = SAffineG1::deserialize_reader(reader)?;
        let krs = SAffineG1::deserialize_reader(reader)?;
        let bs = SAffineG2::deserialize_reader(reader)?;
        Ok(Self { ar, krs, bs })
    }
}

impl BorshSerialize for Groth16G1 {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.alpha.serialize(writer)?;
        self.k.as_slice().serialize(writer)
    }
}

impl BorshDeserialize for Groth16G1 {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let alpha = SAffineG1::deserialize_reader(reader)?;
        let k = Vec::<SAffineG1>::deserialize_reader(reader)?;
        let k = k_from_slice(&k).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Self { alpha, k })
    }
}

impl BorshSerialize for Groth16G2 {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.beta.serialize(writer)?;
        self.delta.serialize(writer)?;
        self.gamma.serialize(writer)
    }
}

impl BorshDeserialize for Groth16G2 {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let beta = SAffineG2::deserialize_reader(reader)?;
        let delta = SAffineG2::deserialize_reader(reader)?;
        let gamma = SAffineG2::deserialize_reader(reader)?;
        Ok(Self { beta, delta, gamma })
    }
}

impl BorshSerialize for Groth16VerifyingKey {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.g1.serialize(writer)?;
        self.g2.serialize(writer)
    }
}

impl BorshDeserialize for Groth16VerifyingKey {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let g1 = Groth16G1::deserialize_reader(reader)?;
        let g2 = Groth16G2::deserialize_reader(reader)?;
        Ok(Self { g1, g2 })
    }
}

impl BorshSerialize for SP1Groth16Bls12381Verifier {
    fn serialize<W: io::Write>(&self, writer: &mut W) -> io::Result<()> {
        self.vk.serialize(writer)?;
        self.vk_hash_tag.serialize(writer)?;
        self.vk_root.serialize(writer)?;
        self.require_success.serialize(writer)
    }
}

impl BorshDeserialize for SP1Groth16Bls12381Verifier {
    fn deserialize_reader<R: io::Read>(reader: &mut R) -> io::Result<Self> {
        let vk = Groth16VerifyingKey::deserialize_reader(reader)?;
        let vk_hash_tag = <[u8; VK_HASH_PREFIX_LENGTH]>::deserialize_reader(reader)?;
        let vk_root = <[u8; 32]>::deserialize_reader(reader)?;
        let require_success = bool::deserialize_reader(reader)?;
        Ok(Self {
            vk_hash_tag,
            vk_root,
            require_success,
            vk,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        Groth16Bls12381Proof, SP1Groth16Bls12381Verifier,
        test_utils::{PROOF, verifier},
    };

    #[test]
    fn test_proof_borsh() {
        let proof = Groth16Bls12381Proof::from_uncompressed_bytes(PROOF).unwrap();
        let serialized = borsh::to_vec(&proof).unwrap();
        assert_eq!(
            serialized,
            [&PROOF[..96], &PROOF[288..], &PROOF[96..288]].concat()
        );
        assert_eq!(
            borsh::from_slice::<Groth16Bls12381Proof>(&serialized).unwrap(),
            proof
        );
    }

    #[test]
    fn test_verifier_borsh() {
        let serialized = borsh::to_vec(&verifier()).unwrap();
        assert_eq!(
            borsh::from_slice::<SP1Groth16Bls12381Verifier>(&serialized).unwrap(),
            verifier()
        );
    }

    #[test]
    fn test_borsh_rejects_invalid_points_and_num_k() {
        let proof = Groth16Bls12381Proof::from_uncompressed_bytes(PROOF).unwrap();
        let mut bytes = borsh::to_vec(&proof).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        assert!(borsh::from_slice::<Groth16Bls12381Proof>(&bytes).is_err());

        // Drops the last K point.
        let mut bytes = borsh::to_vec(&verifier()).unwrap();
        assert_eq!(bytes[96..100], [5, 0, 0, 0]);
        bytes[96] = 4;
        bytes.drain(484..580);
        assert!(borsh::from_slice::<SP1Groth16Bls12381Verifier>(&bytes).is_err());
    }
}
