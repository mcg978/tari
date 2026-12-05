// Copyright 2018 The Tari Project
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
// disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
// following disclaimer in the documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
// products derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
// INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
// USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE
//
// Portions of this file were originally copyrighted (c) 2018 The Grin Developers, issued under the Apache License,
// Version 2.0, available at http://www.apache.org/licenses/LICENSE-2.0.

use std::{
    cmp::Ordering,
    fmt::{Display, Formatter},
};

use blake2::Blake2b;
use borsh::{BorshDeserialize, BorshSerialize};
use digest::consts::{U32, U64};
use serde::{Deserialize, Serialize};
use tari_common_types::types::{CompressedCommitment, CompressedPublicKey, CompressedSignature, FixedHash};
use tari_hashing::TransactionHashDomain;
use tari_utilities::{hex::Hex, message_format::MessageFormat};

use super::TransactionKernelVersion;
use crate::{
    MicroMinotari,
    consensus::DomainSeparatedConsensusHasher,
    transaction_components::{KernelFeatures, TransactionError},
};

/// The transaction kernel tracks the excess for a given transaction. For an explanation of what the excess is, and
/// why it is necessary, refer to the
/// [Mimblewimble TLU post](https://tlu.tarilabs.com/protocols/mimblewimble-1/sources/PITCHME.link.html?highlight=mimblewimble#mimblewimble).
/// The kernel also tracks other transaction metadata, such as the lock height for the transaction (i.e. the earliest
/// this transaction can be mined) and the transaction fee, in cleartext.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransactionKernel {
    pub version: TransactionKernelVersion,
    /// Options for a kernel's structure or use
    pub features: KernelFeatures,
    /// Fee originally included in the transaction this proof is for.
    pub fee: MicroMinotari,
    /// This kernel is not valid earlier than lock_height blocks
    /// The max lock_height of all *inputs* to this transaction
    pub lock_height: u64,
    /// Remainder of the sum of all transaction commitments (minus an offset). If the transaction is well-formed,
    /// amounts plus fee will sum to zero, and the excess is hence a valid public key.
    pub excess: CompressedCommitment,
    /// An aggregated signature of the metadata in this kernel, signed by the individual excess values and the offset
    /// excess of the sender.
    pub excess_sig: CompressedSignature,
    /// This is an optional field that must be set if the transaction contains a burned output.
    pub burn_commitment: Option<CompressedCommitment>,
    /// Post-quantum signature over the SAME kernel challenge (V1PqHybrid and later).
    /// MUST be `None` for V0 (legacy consensus: unknown-field tolerance would hide it
    /// in serialized legacy blocks, so it is enforced in verify_signature by version).
    pub pq_sig: Option<crate::transaction_components::pq_kernel_sig::PqKernelSignature>,
}

impl TransactionKernel {
    pub fn new(
        version: TransactionKernelVersion,
        features: KernelFeatures,
        fee: MicroMinotari,
        lock_height: u64,
        excess: CompressedCommitment,
        excess_sig: CompressedSignature,
        burn_commitment: Option<CompressedCommitment>,
    ) -> TransactionKernel {
        TransactionKernel {
            version,
            features,
            fee,
            lock_height,
            excess,
            excess_sig,
            burn_commitment,
            pq_sig: None,
        }
    }

    /// Produce a canonical hash for a transaction kernel.
    pub fn hash(&self) -> FixedHash {
        // Backward compatibility (audit GATE 3): V0 kernels must hash EXACTLY as
        // upstream — the added pq_sig field must NOT enter the digest for the
        // legacy version, otherwise every existing kernel/genesis/chain hash
        // changes (no-migration hard fork). V1PqHybrid+ includes pq_sig so the PQ
        // material is covered by the canonical hash (tamper-evidence).
        match self.version {
            TransactionKernelVersion::V0 => {
                DomainSeparatedConsensusHasher::<TransactionHashDomain, Blake2b<U32>>::new("transaction_kernel")
                    .chain(&self.version)
                    .chain(&self.features)
                    .chain(&self.fee)
                    .chain(&self.lock_height)
                    .chain(&self.excess)
                    .chain(&self.excess_sig)
                    .chain(&self.burn_commitment)
                    .finalize()
                    .into()
            },
            TransactionKernelVersion::V1PqHybrid => {
                DomainSeparatedConsensusHasher::<TransactionHashDomain, Blake2b<U32>>::new("transaction_kernel")
                    .chain(self)
                    .finalize()
                    .into()
            },
        }
    }

    pub fn new_current_version(
        features: KernelFeatures,
        fee: MicroMinotari,
        lock_height: u64,
        excess: CompressedCommitment,
        excess_sig: CompressedSignature,
        burn_commitment: Option<CompressedCommitment>,
    ) -> TransactionKernel {
        TransactionKernel::new(
            TransactionKernelVersion::get_current_version(),
            features,
            fee,
            lock_height,
            excess,
            excess_sig,
            burn_commitment,
        )
    }

    pub fn is_coinbase(&self) -> bool {
        self.features.is_coinbase()
    }

    /// Is this a burned output kernel?
    pub fn is_burned(&self) -> bool {
        self.features.is_burned()
    }

    pub fn verify_signature(&self) -> Result<(), TransactionError> {
        let excess = self.excess.to_compressed_key();
        let r = self.excess_sig.get_compressed_public_nonce();
        let c = TransactionKernel::build_kernel_signature_challenge(
            self.version,
            r,
            &excess,
            self.fee,
            self.lock_height,
            &self.features,
            &self.burn_commitment,
        );

        let ecc_ok = self
            .excess_sig
            .to_schnorr_signature()?
            .verify_raw_uniform(&excess.to_public_key()?, &c);
        match self.version {
            // Legacy: ECC-only.
            TransactionKernelVersion::V0 => {
                if ecc_ok {
                    // A stray PQ signature on a V0 kernel is a consensus violation: the
                    // version byte excludes it from hybrid rules, so it must not ride along.
                    if self.pq_sig.is_some() {
                        return Err(TransactionError::InvalidSignatureError(
                            "V0 kernel carries a PQ signature".to_string(),
                        ));
                    }
                    Ok(())
                } else {
                    Err(TransactionError::InvalidSignatureError(
                        "Verifying kernel signature".to_string(),
                    ))
                }
            },
            // Hybrid era: ECC AND PQ over the same challenge. The PQ public key binding
            // (scheme registry: which keys are trusted per epoch) is a separate
            // activation-gated concern; verification requires the pk to be transported
            // with the kernel via the pq_pk field on the signature.
            TransactionKernelVersion::V1PqHybrid => {
                if !ecc_ok {
                    return Err(TransactionError::InvalidSignatureError(
                        "Verifying kernel signature (ECC leg)".to_string(),
                    ));
                }
                let pq = self.pq_sig.as_ref().ok_or_else(|| {
                    TransactionError::InvalidSignatureError(
                        "V1PqHybrid kernel missing PQ signature".to_string(),
                    )
                })?;
                // AND mode: PQ challenge = domain tag || canonical kernel challenge
                let mut pq_msg = Vec::with_capacity(64 + 16);
                pq_msg.extend_from_slice(b"tari.pq.kernel\0\0");
                pq_msg.extend_from_slice(&c);
                if pq.verify(pq.pq_public_key(), &pq_msg)
                    .map_err(|e| TransactionError::InvalidSignatureError(format!("PQ sig parse: {e}")))?
                {
                    Ok(())
                } else {
                    Err(TransactionError::InvalidSignatureError(
                        "Verifying kernel PQ signature".to_string(),
                    ))
                }
            },
        }
    }

    /// This gets the burn commitment if it exists
    pub fn get_burn_commitment(&self) -> Result<&CompressedCommitment, TransactionError> {
        match self.burn_commitment {
            Some(ref burn_commitment) => Ok(burn_commitment),
            None => Err(TransactionError::InvalidKernel("Burn commitment not found".to_string())),
        }
    }

    /// Helper function to creates the kernel excess signature challenge.
    /// The challenge is defined as the hash of the following data:
    ///  Public nonce
    ///  Fee
    ///  Lock height
    ///  Features of the kernel
    ///  Burn commitment if present
    pub fn build_kernel_signature_challenge(
        version: TransactionKernelVersion,
        sum_public_nonces: &CompressedPublicKey,
        total_excess: &CompressedPublicKey,
        fee: MicroMinotari,
        lock_height: u64,
        features: &KernelFeatures,
        burn_commitment: &Option<CompressedCommitment>,
    ) -> [u8; 64] {
        // We build the message separately to help with hardware wallet support. This reduces the amount of data that
        // needs to be transferred in order to sign the signature.
        let message =
            TransactionKernel::build_kernel_signature_message(version, fee, lock_height, features, burn_commitment);
        TransactionKernel::finalize_kernel_signature_challenge(version, sum_public_nonces, total_excess, &message)
    }

    /// Helper function to finalize the kernel excess signature challenge.
    pub fn finalize_kernel_signature_challenge(
        version: TransactionKernelVersion,
        sum_public_nonces: &CompressedPublicKey,
        total_excess: &CompressedPublicKey,
        message: &[u8; 32],
    ) -> [u8; 64] {
        let common = DomainSeparatedConsensusHasher::<TransactionHashDomain, Blake2b<U64>>::new("kernel_signature")
            .chain(sum_public_nonces)
            .chain(total_excess)
            .chain(message);
        match version {
            TransactionKernelVersion::V0 | TransactionKernelVersion::V1PqHybrid => {
                common.finalize().into()
            },
        }
    }

    /// Convenience function to create the entire kernel signature message for the challenge. This contains all data
    /// outside of the signing keys and nonces.
    pub fn build_kernel_signature_message(
        version: TransactionKernelVersion,
        fee: MicroMinotari,
        lock_height: u64,
        features: &KernelFeatures,
        burn_commitment: &Option<CompressedCommitment>,
    ) -> [u8; 32] {
        let common = DomainSeparatedConsensusHasher::<TransactionHashDomain, Blake2b<U32>>::new("kernel_message")
            .chain(&version)
            .chain(&fee)
            .chain(&lock_height)
            .chain(features)
            .chain(burn_commitment);
        match version {
            TransactionKernelVersion::V0 | TransactionKernelVersion::V1PqHybrid => {
                common.finalize().into()
            },
        }
    }
}

impl Display for TransactionKernel {
    fn fmt(&self, fmt: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(
            fmt,
            "Fee: {}\nLock height: {}\nFeatures: {:?}\nExcess: {}\nExcess signature: {}\nCommitment: {}\n",
            self.fee,
            self.lock_height,
            self.features,
            self.excess.to_hex(),
            self.excess_sig
                .to_json()
                .unwrap_or_else(|_| "Failed to serialize signature".into()),
            match self.burn_commitment {
                Some(ref burn_commitment) => burn_commitment.to_hex(),
                None => "None".to_string(),
            }
        )
    }
}

impl PartialOrd for TransactionKernel {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TransactionKernel {
    fn cmp(&self, other: &Self) -> Ordering {
        self.excess_sig.cmp(&other.excess_sig)
    }
}
// Version-gated borsh serialization GATE-3 (wire compatibility):
// V0 kernels serialize EXACTLY as upstream (7 fields, no pq_sig) so every
// existing chain/store/fixture byte remains valid — no chain split, old data
// migrates in place. V1PqHybrid prefixes the version discriminant and appends
// the PQ leg. Deserialize tries the V0 layout first (strict), then V1.

// ---------------------------------------------------------------------------
// GATE-3 wire compatibility (serde/bincode store format):
// lmdb stores kernels via bincode over serde. The V0 layout must be
// byte-identical to upstream, or every existing chain fixture/genesis fails
// (equivalent to a chain split). The PQ leg rides ONLY in hybrid-era rows.
// ---------------------------------------------------------------------------
impl serde::Serialize for TransactionKernel {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let hybrid = matches!(self.version, TransactionKernelVersion::V1PqHybrid);
        let field_count: Option<u16> = if hybrid { Some(8) } else { Some(7) };
        let mut st = match field_count {
            Some(8) => serializer.serialize_struct("TransactionKernel", 8)?,
            _ => serializer.serialize_struct("TransactionKernel", 7)?,
        };
        serde::ser::SerializeStruct::serialize_field(&mut st, "version", &self.version)?;
        serde::ser::SerializeStruct::serialize_field(&mut st, "features", &self.features)?;
        serde::ser::SerializeStruct::serialize_field(&mut st, "fee", &self.fee)?;
        serde::ser::SerializeStruct::serialize_field(&mut st, "lock_height", &self.lock_height)?;
        serde::ser::SerializeStruct::serialize_field(&mut st, "excess", &self.excess)?;
        serde::ser::SerializeStruct::serialize_field(&mut st, "excess_sig", &self.excess_sig)?;
        serde::ser::SerializeStruct::serialize_field(&mut st, "burn_commitment", &self.burn_commitment)?;
        if hybrid {
            serde::ser::SerializeStruct::serialize_field(&mut st, "pq_sig", &self.pq_sig)?;
        }
        serde::ser::SerializeStruct::end(st)
    }
}


impl<'de> serde::Deserialize<'de> for TransactionKernel {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KernelVisitor;

        impl<'de> serde::de::Visitor<'de> for KernelVisitor {
            type Value = TransactionKernel;

            fn expecting(&self, f: &mut core::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a versioned TransactionKernel")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                // Named formats (serde_json fixtures, logs). Decode version first,
                // then collect only the fields the version's layout requires.
                // Named formats may emit keys in any order (serde_json's default map is
                // BTreeMap — sorted!) so do NOT assume "version" comes first.
                let mut version: Option<TransactionKernelVersion> = None;
                let mut features: Option<KernelFeatures> = None;
                let mut fee: Option<MicroMinotari> = None;
                let mut lock_height: Option<u64> = None;
                let mut excess: Option<CompressedCommitment> = None;
                let mut excess_sig: Option<CompressedSignature> = None;
                let mut burn_commitment: Option<Option<CompressedCommitment>> = None;
                let mut pq_sig: Option<Option<
                    crate::transaction_components::pq_kernel_sig::PqKernelSignature,
                >> = None;
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "version" => version = Some(map.next_value()?),
                        "features" => features = Some(map.next_value()?),
                        "fee" => fee = Some(map.next_value()?),
                        "lock_height" => lock_height = Some(map.next_value()?),
                        "excess" => excess = Some(map.next_value()?),
                        "excess_sig" => excess_sig = Some(map.next_value()?),
                        "burn_commitment" => burn_commitment = Some(map.next_value()?),
                        "pq_sig" => pq_sig = Some(map.next_value()?),
                        _ => {
                            let _ = map.next_value::<serde::de::IgnoredAny>()?;
                        },
                    }
                }
                let version =
                    version.ok_or_else(|| serde::de::Error::missing_field("version"))?;
                let features = features.ok_or_else(|| serde::de::Error::missing_field("features"))?;
                let fee = fee.ok_or_else(|| serde::de::Error::missing_field("fee"))?;
                let lock_height =
                    lock_height.ok_or_else(|| serde::de::Error::missing_field("lock_height"))?;
                let excess = excess.ok_or_else(|| serde::de::Error::missing_field("excess"))?;
                let excess_sig =
                    excess_sig.ok_or_else(|| serde::de::Error::missing_field("excess_sig"))?;
                let burn_commitment = burn_commitment
                    .ok_or_else(|| serde::de::Error::missing_field("burn_commitment"))?;
                let pq_sig = match version {
                    TransactionKernelVersion::V0 => {
                        if pq_sig.is_some() {
                            return Err(serde::de::Error::custom(
                                "V0 kernel carries a pq_sig field",
                            ));
                        }
                        None
                    },
                    TransactionKernelVersion::V1PqHybrid => {
                        pq_sig.ok_or_else(|| serde::de::Error::missing_field("pq_sig"))?
                    },
                };
                Ok(TransactionKernel {
                    version,
                    features,
                    fee,
                    lock_height,
                    excess,
                    excess_sig,
                    burn_commitment,
                    pq_sig,
                })
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                // bincode is positional: first field is the version — branch on it
                // and consume ONLY the layout that matches, byte-for-byte either
                // the upstream V0 tuple or the hybrid 8-tuple.
                let version: TransactionKernelVersion = seq
                    .next_element()?
                    .ok_or_else(|| serde::de::Error::invalid_length(0, &"kernel version"))?;
                match version {
                    TransactionKernelVersion::V0 => {
                        let features: KernelFeatures = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(1, &"kernel fields"))?;
                        let fee: MicroMinotari = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(2, &"kernel fields"))?;
                        let lock_height: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(3, &"kernel fields"))?;
                        let excess: CompressedCommitment = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(4, &"kernel fields"))?;
                        let excess_sig: CompressedSignature = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(5, &"kernel fields"))?;
                        let burn_commitment: Option<CompressedCommitment> = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(6, &"kernel fields"))?;
                        Ok(TransactionKernel {
                            version,
                            features,
                            fee,
                            lock_height,
                            excess,
                            excess_sig,
                            burn_commitment,
                            pq_sig: None,
                        })
                    },
                    TransactionKernelVersion::V1PqHybrid => {
                        let features: KernelFeatures = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(1, &"kernel fields"))?;
                        let fee: MicroMinotari = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(2, &"kernel fields"))?;
                        let lock_height: u64 = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(3, &"kernel fields"))?;
                        let excess: CompressedCommitment = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(4, &"kernel fields"))?;
                        let excess_sig: CompressedSignature = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(5, &"kernel fields"))?;
                        let burn_commitment: Option<CompressedCommitment> = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(6, &"kernel fields"))?;
                        let pq_sig: Option<
                            crate::transaction_components::pq_kernel_sig::PqKernelSignature,
                        > = seq
                            .next_element()?
                            .ok_or_else(|| serde::de::Error::invalid_length(7, &"kernel fields"))?;
                        Ok(TransactionKernel {
                            version,
                            features,
                            fee,
                            lock_height,
                            excess,
                            excess_sig,
                            burn_commitment,
                            pq_sig,
                        })
                    },
                }
            }
        }

        deserializer.deserialize_struct(
            "TransactionKernel",
            &[
                "version",
                "features",
                "fee",
                "lock_height",
                "excess",
                "excess_sig",
                "burn_commitment",
                "pq_sig",
            ],
            KernelVisitor,
        )
    }
}

impl borsh::BorshSerialize for TransactionKernel {
    fn serialize<W: std::io::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        BorshSerialize::serialize(&self.version, writer)?;
        BorshSerialize::serialize(&self.features, writer)?;
        BorshSerialize::serialize(&self.fee, writer)?;
        BorshSerialize::serialize(&self.lock_height, writer)?;
        BorshSerialize::serialize(&self.excess, writer)?;
        BorshSerialize::serialize(&self.excess_sig, writer)?;
        BorshSerialize::serialize(&self.burn_commitment, writer)?;
        if matches!(self.version, TransactionKernelVersion::V1PqHybrid) {
            // PQ material rides ONLY in the hybrid era; its inclusion inside the
            // hash is what makes the PQ signature tamper-evident.
            BorshSerialize::serialize(&self.pq_sig, writer)?;
        }
        Ok(())
    }
}

impl borsh::BorshDeserialize for TransactionKernel {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let version = TransactionKernelVersion::deserialize_reader(reader)?;
        match version {
            TransactionKernelVersion::V0 => {
                // Upstream layout byte-for-byte. pq_sig MUST be None on V0
                // (consensus rule enforced in verify_signature).
                Ok(TransactionKernel {
                    version,
                    features: KernelFeatures::deserialize_reader(reader)?,
                    fee: MicroMinotari::deserialize_reader(reader)?,
                    lock_height: u64::deserialize_reader(reader)?,
                    excess: CompressedCommitment::deserialize_reader(reader)?,
                    excess_sig: CompressedSignature::deserialize_reader(reader)?,
                    burn_commitment: Option::<CompressedCommitment>::deserialize_reader(reader)?,
                    pq_sig: None,
                })
            },
            TransactionKernelVersion::V1PqHybrid => {
                let features = KernelFeatures::deserialize_reader(reader)?;
                let fee = MicroMinotari::deserialize_reader(reader)?;
                let lock_height = u64::deserialize_reader(reader)?;
                let excess = CompressedCommitment::deserialize_reader(reader)?;
                let excess_sig = CompressedSignature::deserialize_reader(reader)?;
                let burn_commitment = Option::<CompressedCommitment>::deserialize_reader(reader)?;
                let pq_sig = Option::<
                    crate::transaction_components::pq_kernel_sig::PqKernelSignature,
                >::deserialize_reader(reader)?;
                Ok(TransactionKernel {
                    version,
                    features,
                    fee,
                    lock_height,
                    excess,
                    excess_sig,
                    burn_commitment,
                    pq_sig,
                })
            },
        }
    }
}


#[cfg(test)]
mod pq_hybrid_tests {
    use super::*;
    use crate::transaction_components::pq_kernel_sig::{PqKernelSignature, PqScheme};

    /// Build a V1PqHybrid kernel with a valid ECC sig (mirrors test_helpers::create_signature
    /// but stamps the hybrid version) plus a caller-provided PQ leg.
    fn hybrid_kernel_with_pq(pq: Option<PqKernelSignature>) -> TransactionKernel {
        use crate::transaction_components::pq_kernel_sig::{PqKernelSignature, PqScheme};
        use crate::transaction_components::TransactionKernelVersion;
        use ml_dsa::MlDsa65;
        use tari_crypto::keys::{PublicKey, SecretKey};
        use tari_crypto::ristretto::{RistrettoPublicKey, RistrettoSecretKey};
        use tari_crypto::signatures::CompressedSchnorrSignature;
        use tari_crypto::tari_utilities::ByteArray as _;

        let fee = MicroMinotari(5_000);
        let lock = 0u64;
        let features = KernelFeatures::empty();
        let k = RistrettoSecretKey::random(&mut rand::rng());
        let r = RistrettoSecretKey::random(&mut rand::rng());
        let excess = CompressedPublicKey::from_secret_key(&k);
        let nonce_pub = CompressedPublicKey::from_secret_key(&r);
        let e = TransactionKernel::build_kernel_signature_challenge(
            TransactionKernelVersion::V1PqHybrid,
            &nonce_pub,
            &excess,
            fee,
            lock,
            &features,
            &None,
        );
        let sig = tari_crypto::ristretto::RistrettoSchnorr::sign_raw_uniform(&k, r.clone(), &e).unwrap();
        TransactionKernel {
            version: TransactionKernelVersion::V1PqHybrid,
            features,
            fee,
            lock_height: lock,
            excess: CompressedCommitment::from_compressed_key(excess.clone()),
            excess_sig: CompressedSchnorrSignature::new(
                tari_crypto::compressed_key::CompressedKey::new(nonce_pub.as_bytes()),
                sig.get_signature().clone(),
            ),
            burn_commitment: None,
            pq_sig: pq,
        }
    }

    fn falcon_sig(msg: &[u8]) -> PqKernelSignature {
        use pqcrypto_falcon::falcon512::{detached_sign, keypair};
        use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};
        let (pk, sk) = keypair();
        PqKernelSignature {
            scheme: PqScheme::Falcon512,
            signature: detached_sign(msg, &sk).as_bytes().to_vec(),
            public_key: pk.as_bytes().to_vec(),
        }
    }

    fn mldsa_sig(msg: &[u8]) -> super::super::pq_kernel_sig::PqKernelSignature {
        use ml_dsa::{Generate, Keypair, MlDsa65, SignatureEncoding, Signer};
        let mut rng = rand::rng();
        let sk = ml_dsa::SigningKey::<MlDsa65>::try_generate_from_rng(&mut rng).unwrap();
        let vk = sk.verifying_key();
        PqKernelSignature {
            scheme: PqScheme::MlDsa65,
            signature: sk.sign(msg).to_bytes().as_slice().to_vec(),
            public_key: vk.encode().to_vec(),
        }
    }

    #[test]
    fn hybrid_kernel_accepts_valid_pq_leg() {
        let mut k = hybrid_kernel_with_pq(None);
        let c = TransactionKernel::build_kernel_signature_challenge(
            k.version,
            k.excess_sig.get_compressed_public_nonce(),
            &k.excess.to_compressed_key(),
            k.fee,
            k.lock_height,
            &k.features,
            &k.burn_commitment,
        );
        let mut msg = b"tari.pq.kernel\0\0".to_vec();
        msg.extend_from_slice(&c);
        k.pq_sig = Some(falcon_sig(&msg));
        assert!(k.verify_signature().is_ok());
    }

    #[test]
    fn hybrid_kernel_rejects_wrong_pq_message() {
        let mut k = hybrid_kernel_with_pq(None);
        // attacker signs a DIFFERENT kernel's challenge
        let mut other = b"tari.pq.kernel\0\0".to_vec();
        other.extend_from_slice(&[7u8; 64]);
        k.pq_sig = Some(falcon_sig(&other));
        assert!(k.verify_signature().is_err());
    }

    #[test]
    fn hybrid_kernel_requires_pq_leg() {
        let k = hybrid_kernel_with_pq(None);
        assert!(k.verify_signature().is_err());
    }

    #[test]
    fn hybrid_kernel_rejects_tampered_pq() {
        let mut k = hybrid_kernel_with_pq(None);
        let c = TransactionKernel::build_kernel_signature_challenge(
            k.version,
            k.excess_sig.get_compressed_public_nonce(),
            &k.excess.to_compressed_key(),
            k.fee,
            k.lock_height,
            &k.features,
            &k.burn_commitment,
        );
        let mut msg = b"tari.pq.kernel\0\0".to_vec();
        msg.extend_from_slice(&c);
        let mut s = falcon_sig(&msg);
        let n = s.signature.len();
        s.signature[n - 1] ^= 0xAA;
        k.pq_sig = Some(s);
        assert!(k.verify_signature().is_err());
    }

    #[test]
    fn hybrid_kernel_accepts_mldsa_leg() {
        let mut k = hybrid_kernel_with_pq(None);
        let c = TransactionKernel::build_kernel_signature_challenge(
            k.version,
            k.excess_sig.get_compressed_public_nonce(),
            &k.excess.to_compressed_key(),
            k.fee,
            k.lock_height,
            &k.features,
            &k.burn_commitment,
        );
        let mut msg = b"tari.pq.kernel\0\0".to_vec();
        msg.extend_from_slice(&c);
        k.pq_sig = Some(mldsa_sig(&msg));
        assert!(k.verify_signature().is_ok());
    }

    #[test]
    fn v0_kernel_with_stray_pq_rejected() {
        use crate::test_helpers;
        let mut k = test_helpers::create_test_kernel(0.into(), 0, KernelFeatures::empty());
        let c = TransactionKernel::build_kernel_signature_challenge(
            k.version,
            k.excess_sig.get_compressed_public_nonce(),
            &k.excess.to_compressed_key(),
            k.fee,
            k.lock_height,
            &k.features,
            &k.burn_commitment,
        );
        let mut msg = b"tari.pq.kernel\0\0".to_vec();
        msg.extend_from_slice(&c);
        k.pq_sig = Some(falcon_sig(&msg));
        assert!(k.verify_signature().is_err());
        k.pq_sig = None;
        assert!(k.verify_signature().is_ok());
    }
}
