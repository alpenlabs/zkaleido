//! Serde support, with the same structure as in `zkaleido-sp1-groth16-verifier`.
//!
//! Human-readable formats get a point's coordinates as hex strings, all others its uncompressed
//! bytes. Every point is validated when deserialized.

use serde::{
    Deserialize, Deserializer, Serialize, Serializer, de::Error as DeError, ser::SerializeStruct,
};

use crate::{
    error::{BufferLengthError, InvalidDataFormatError, SerializationError},
    types::{
        constant::{FP_SIZE, VK_HASH_PREFIX_LENGTH},
        encoding::Encoding,
        g1::SAffineG1,
        g2::SAffineG2,
        proof::Groth16Bls12381Proof,
        vk::{Groth16G1, Groth16G2, Groth16VerifyingKey, k_from_slice},
    },
    verifier::SP1Groth16Bls12381Verifier,
};

#[derive(Serialize, Deserialize)]
struct SAffineG1Helper {
    x: String,
    y: String,
}

#[derive(Serialize, Deserialize)]
struct SAffineG2Helper {
    x: Fp2Helper,
    y: Fp2Helper,
}

#[derive(Serialize, Deserialize)]
struct Fp2Helper {
    real: String,
    imaginary: String,
}

impl From<&SAffineG1> for SAffineG1Helper {
    fn from(value: &SAffineG1) -> Self {
        let bytes = value.0.to_uncompressed();
        let (x, y) = bytes.split_at(FP_SIZE);
        Self {
            x: serialize_fp_to_hex(x),
            y: serialize_fp_to_hex(y),
        }
    }
}

impl TryFrom<SAffineG1Helper> for SAffineG1 {
    type Error = SerializationError;

    fn try_from(value: SAffineG1Helper) -> Result<Self, Self::Error> {
        let bytes = [
            deserialize_fp_from_hex(&value.x)?,
            deserialize_fp_from_hex(&value.y)?,
        ]
        .concat();
        Self::from_bytes(&bytes, Encoding::Uncompressed)
    }
}

impl Serialize for SAffineG1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            SAffineG1Helper::from(self).serialize(serializer)
        } else {
            self.0.to_uncompressed().as_slice().serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for SAffineG1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            SAffineG1Helper::deserialize(deserializer)?.try_into()
        } else {
            let bytes = Vec::<u8>::deserialize(deserializer)?;
            Self::from_bytes(&bytes, Encoding::Uncompressed)
        }
        .map_err(DeError::custom)
    }
}

// gnark's encoding puts the imaginary part of a coordinate first.
impl From<&SAffineG2> for SAffineG2Helper {
    fn from(value: &SAffineG2) -> Self {
        let bytes = value.0.to_uncompressed();
        let (x, y) = bytes.split_at(2 * FP_SIZE);
        let [x, y] = [x, y].map(|coordinate| {
            let (imaginary, real) = coordinate.split_at(FP_SIZE);
            Fp2Helper {
                real: serialize_fp_to_hex(real),
                imaginary: serialize_fp_to_hex(imaginary),
            }
        });
        Self { x, y }
    }
}

impl TryFrom<SAffineG2Helper> for SAffineG2 {
    type Error = SerializationError;

    fn try_from(value: SAffineG2Helper) -> Result<Self, Self::Error> {
        let bytes = [
            deserialize_fp_from_hex(&value.x.imaginary)?,
            deserialize_fp_from_hex(&value.x.real)?,
            deserialize_fp_from_hex(&value.y.imaginary)?,
            deserialize_fp_from_hex(&value.y.real)?,
        ]
        .concat();
        Self::from_bytes(&bytes, Encoding::Uncompressed)
    }
}

impl Serialize for SAffineG2 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            SAffineG2Helper::from(self).serialize(serializer)
        } else {
            self.0.to_uncompressed().as_slice().serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for SAffineG2 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            SAffineG2Helper::deserialize(deserializer)?.try_into()
        } else {
            let bytes = Vec::<u8>::deserialize(deserializer)?;
            Self::from_bytes(&bytes, Encoding::Uncompressed)
        }
        .map_err(DeError::custom)
    }
}

fn serialize_fp_to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn deserialize_fp_from_hex(value: &str) -> Result<Vec<u8>, SerializationError> {
    let bytes = hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|_| InvalidDataFormatError)?;
    if bytes.len() != FP_SIZE {
        return Err(BufferLengthError {
            context: "Fp",
            expected: FP_SIZE,
            actual: bytes.len(),
        }
        .into());
    }
    Ok(bytes)
}

impl Serialize for Groth16Bls12381Proof {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Groth16Bls12381Proof", 3)?;
        state.serialize_field("ar", &self.ar)?;
        state.serialize_field("krs", &self.krs)?;
        state.serialize_field("bs", &self.bs)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Groth16Bls12381Proof {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Groth16ProofHelper {
            ar: SAffineG1,
            krs: SAffineG1,
            bs: SAffineG2,
        }

        let Groth16ProofHelper { ar, krs, bs } = Deserialize::deserialize(deserializer)?;
        Ok(Self { ar, krs, bs })
    }
}

impl Serialize for Groth16G1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Groth16G1", 2)?;
        state.serialize_field("alpha", &self.alpha)?;
        state.serialize_field("k", self.k.as_slice())?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Groth16G1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Groth16G1Helper {
            alpha: SAffineG1,
            k: Vec<SAffineG1>,
        }

        let Groth16G1Helper { alpha, k } = Deserialize::deserialize(deserializer)?;
        let k = k_from_slice(&k).map_err(DeError::custom)?;
        Ok(Self { alpha, k })
    }
}

impl Serialize for Groth16G2 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Groth16G2", 3)?;
        state.serialize_field("beta", &self.beta)?;
        state.serialize_field("delta", &self.delta)?;
        state.serialize_field("gamma", &self.gamma)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Groth16G2 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Groth16G2Helper {
            beta: SAffineG2,
            delta: SAffineG2,
            gamma: SAffineG2,
        }

        let Groth16G2Helper { beta, delta, gamma } = Deserialize::deserialize(deserializer)?;
        Ok(Self { beta, delta, gamma })
    }
}

impl Serialize for Groth16VerifyingKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Groth16VerifyingKey", 2)?;
        state.serialize_field("g1", &self.g1)?;
        state.serialize_field("g2", &self.g2)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Groth16VerifyingKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Groth16VerifyingKeyHelper {
            g1: Groth16G1,
            g2: Groth16G2,
        }

        let Groth16VerifyingKeyHelper { g1, g2 } = Deserialize::deserialize(deserializer)?;
        Ok(Self { g1, g2 })
    }
}

impl Serialize for SP1Groth16Bls12381Verifier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("SP1Groth16Bls12381Verifier", 4)?;
        state.serialize_field("vk", &self.vk)?;
        state.serialize_field("vk_hash_tag", &self.vk_hash_tag)?;
        state.serialize_field("vk_root", &self.vk_root)?;
        state.serialize_field("require_success", &self.require_success)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for SP1Groth16Bls12381Verifier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct SP1Groth16VerifierHelper {
            vk: Groth16VerifyingKey,
            vk_hash_tag: [u8; VK_HASH_PREFIX_LENGTH],
            vk_root: [u8; 32],
            require_success: bool,
        }

        let helper = SP1Groth16VerifierHelper::deserialize(deserializer)?;
        Ok(Self {
            vk_hash_tag: helper.vk_hash_tag,
            vk_root: helper.vk_root,
            require_success: helper.require_success,
            vk: helper.vk,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_utils::{PROOF, verifier};

    fn proof() -> Groth16Bls12381Proof {
        Groth16Bls12381Proof::from_uncompressed_bytes(PROOF).unwrap()
    }

    #[test]
    fn test_proof_serde_json() {
        let fp = |index: usize| serialize_fp_to_hex(&PROOF[FP_SIZE * index..FP_SIZE * (index + 1)]);
        let json = serde_json::to_value(proof()).unwrap();
        assert_eq!(
            json,
            json!({
                "ar": { "x": fp(0), "y": fp(1) },
                "krs": { "x": fp(6), "y": fp(7) },
                "bs": {
                    "x": { "real": fp(3), "imaginary": fp(2) },
                    "y": { "real": fp(5), "imaginary": fp(4) },
                },
            })
        );
        assert_eq!(
            serde_json::from_value::<Groth16Bls12381Proof>(json).unwrap(),
            proof()
        );
    }

    #[test]
    fn test_proof_serde_bincode() {
        let bytes = bincode::serialize(&proof()).unwrap();
        assert_eq!(
            bincode::deserialize::<Groth16Bls12381Proof>(&bytes).unwrap(),
            proof()
        );
    }

    #[test]
    fn test_verifier_serde_json() {
        let json = serde_json::to_string(&verifier()).unwrap();
        assert_eq!(
            serde_json::from_str::<SP1Groth16Bls12381Verifier>(&json).unwrap(),
            verifier()
        );
    }

    #[test]
    fn test_verifier_serde_bincode() {
        let bytes = bincode::serialize(&verifier()).unwrap();
        assert_eq!(
            bincode::deserialize::<SP1Groth16Bls12381Verifier>(&bytes).unwrap(),
            verifier()
        );
    }

    #[test]
    fn test_json_rejects_invalid_points_and_num_k() {
        let mut json = serde_json::to_value(proof()).unwrap();
        json["ar"]["y"] = json["ar"]["x"].clone();
        assert!(serde_json::from_value::<Groth16Bls12381Proof>(json).is_err());

        let mut json = serde_json::to_value(verifier()).unwrap();
        json["vk"]["g1"]["k"].as_array_mut().unwrap().pop();
        assert!(serde_json::from_value::<SP1Groth16Bls12381Verifier>(json).is_err());
    }
}
