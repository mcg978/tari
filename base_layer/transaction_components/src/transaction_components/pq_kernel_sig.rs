// PQ signature support for hybrid kernels (pq-migration branch).
// Minimal, self-contained: mirrors tari_pq_lab/src/pq (Falcon-512 PQClean + ML-DSA-65).
// When the lab crate is published this module becomes a re-export.

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};

/// PQ scheme registry for kernel signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[repr(u8)]
#[borsh(use_discriminant = true)]
pub enum PqScheme {
    Falcon512 = 0xF1,
    MlDsa65 = 0xF2,
}

impl PqScheme {
    pub fn sig_bytes(self) -> usize {
        match self {
            PqScheme::Falcon512 => 666,  // PQCLEAN_FALCON512_CLEAN_CRYPTO_BYTES
            PqScheme::MlDsa65 => 3309,   // FIPS 204 fixed size
        }
    }
    pub fn pk_bytes(self) -> usize {
        match self {
            PqScheme::Falcon512 => 897,
            PqScheme::MlDsa65 => 1952,
        }
    }
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0xF1 => Some(PqScheme::Falcon512),
            0xF2 => Some(PqScheme::MlDsa65),
            _ => None,
        }
    }
}

/// A PQ signature over the kernel challenge: scheme-tagged sig + public key.
/// The public key rides with the kernel during the hybrid era; a future activation
/// moves it into a protocol-level registry (TideCoin-style scheme registry pattern
/// studied in tari-pq-lab).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct PqKernelSignature {
    pub scheme: PqScheme,
    pub signature: Vec<u8>,
    pub public_key: Vec<u8>,
}

impl PqKernelSignature {
    pub fn pq_public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Verify `msg` under the carried public key (length-checked against the scheme).
    pub fn verify(&self, pk_bytes: &[u8], msg: &[u8]) -> Result<bool, String> {
        let expected_pk = self.scheme.pk_bytes();
        if pk_bytes.len() != expected_pk {
            return Err(format!("pk length {} != {} for scheme", pk_bytes.len(), expected_pk));
        }
        match self.scheme {
            PqScheme::Falcon512 => pq_falcon_verify(&self.signature, pk_bytes, msg),
            PqScheme::MlDsa65 => pq_mldsa_verify(&self.signature, pk_bytes, msg),
        }
    }
}

fn pq_falcon_validate_pk(pk: &[u8]) -> Result<(), String> {
    use pqcrypto_falcon::falcon512::PublicKey;
    use pqcrypto_traits::sign::PublicKey as _;
    PublicKey::from_bytes(pk).map_err(|e| format!("falcon pk: {e:?}"))?;
    Ok(())
}

fn pq_falcon_verify(sig: &[u8], pk: &[u8], msg: &[u8]) -> Result<bool, String> {
    use pqcrypto_falcon::falcon512::{verify_detached_signature, DetachedSignature, PublicKey};
    use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
    let pk = PublicKey::from_bytes(pk).map_err(|e| format!("falcon pk: {e:?}"))?;
    let d = DetachedSignature::from_bytes(sig).map_err(|e| format!("falcon sig: {e:?}"))?;
    Ok(verify_detached_signature(&d, msg, &pk).is_ok())
}

fn pq_mldsa_verify(sig: &[u8], pk: &[u8], msg: &[u8]) -> Result<bool, String> {
    use ml_dsa::{common, KeyInit, MlDsa65, Signature, SignatureEncoding, Verifier, VerifyingKey};
    // ml_dsa re-exports crypto-common as `common`; Key<VerifyingKey<MlDsa65>> =
    // Array<u8, 1952>. KeyInit::new takes &Key<Self> and decodes.
    let key = common::Key::<VerifyingKey<MlDsa65>>::try_from(pk.to_vec())
        .map_err(|_| "mldsa pk len".to_string())?;
    let vk = VerifyingKey::<MlDsa65>::new(&key);
    let repr: <Signature<MlDsa65> as SignatureEncoding>::Repr =
        sig.to_vec().try_into().map_err(|_| "mldsa sig len".to_string())?;
    let s = Signature::<MlDsa65>::decode(&repr).ok_or_else(|| "mldsa decode".to_string())?;
    Ok(vk.verify(msg, &s).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falcon_roundtrip_small_msg() {
        use pqcrypto_falcon::falcon512::{detached_sign, keypair};
        use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
        let (pk, sk) = keypair();
        let msg = b"kernel challenge bytes";
        let sig = detached_sign(msg, &sk).as_bytes().to_vec();
        let s = PqKernelSignature {
            scheme: PqScheme::Falcon512,
            signature: sig,
            public_key: pk.as_bytes().to_vec(),
        };
        assert!(s.verify(s.pq_public_key(), msg).unwrap());
        assert!(!s.verify(s.pq_public_key(), b"other").unwrap());
    }

    #[test]
    fn mldsa_roundtrip_small_msg() {
        use ml_dsa::{Generate, Keypair, MlDsa65, SignatureEncoding, Signer};
        let mut rng = rand::rng();
        let sk = ml_dsa::SigningKey::<MlDsa65>::try_generate_from_rng(&mut rng).unwrap();
        let vk = sk.verifying_key();
        let msg = b"kernel challenge bytes";
        let sig = sk.sign(msg).to_bytes().as_slice().to_vec();
        let s = PqKernelSignature {
            scheme: PqScheme::MlDsa65,
            signature: sig,
            public_key: vk.encode().to_vec(),
        };
        assert!(s.verify(s.pq_public_key(), msg).unwrap());
        assert!(!s.verify(s.pq_public_key(), b"other").unwrap());
    }

    #[test]
    fn wrong_pk_length_rejected() {
        let s = PqKernelSignature {
            scheme: PqScheme::Falcon512,
            signature: vec![0u8; 10],
            public_key: vec![0u8; 10],
        };
        assert!(s.verify(&s.public_key, b"x").is_err());
    }
}
