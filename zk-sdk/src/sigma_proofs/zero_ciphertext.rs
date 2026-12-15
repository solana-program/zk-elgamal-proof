//! The zero-ciphertext sigma proof system.
//!
//! The protocol guarantees computational soundness (by the hardness of discrete log) and perfect
//! zero-knowledge in the random oracle model.

use {
    crate::{
        curve::{
            ristretto::{CompressedRistretto, RistrettoPoint},
            scalar::Scalar,
            traits::{IsIdentity, MultiscalarMul},
        },
        encryption::{
            elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
            pedersen::H,
        },
        random::random_scalar,
        sigma_proofs::{
            canonical_scalar_from_optional_slice,
            errors::{SigmaProofVerificationError, ZeroCiphertextProofVerificationError},
            ristretto_point_from_optional_slice,
        },
        transcript::TranscriptProtocol,
    },
    merlin::Transcript,
    solana_zk_sdk_pod::{sigma_proofs::PodZeroCiphertextProof, UNIT_LEN},
    zeroize::Zeroize,
};

/// Byte length of a zero-ciphertext proof.
const ZERO_CIPHERTEXT_PROOF_LEN: usize = UNIT_LEN * 3;

/// Zero-ciphertext proof.
///
/// Contains all the elliptic curve and scalar components that make up the sigma protocol.
#[allow(non_snake_case)]
#[derive(Clone)]
pub struct ZeroCiphertextProof {
    Y_P: CompressedRistretto,
    Y_D: CompressedRistretto,
    z: Scalar,
}

#[allow(non_snake_case)]
impl ZeroCiphertextProof {
    /// Creates a zero-ciphertext proof.
    ///
    /// This function is randomized. It samples scalars internally using operating system randomness.
    ///
    /// * `elgamal_keypair` - The ElGamal keypair associated with the ciphertext to be proved
    /// * `ciphertext` - The main ElGamal ciphertext to be proved
    /// * `transcript` - The transcript that does the bookkeeping for the Fiat-Shamir heuristic
    pub fn new(
        elgamal_keypair: &ElGamalKeypair,
        ciphertext: &ElGamalCiphertext,
        transcript: &mut Transcript,
    ) -> Self {
        Self::hash_context_into_transcript(elgamal_keypair.pubkey(), ciphertext, transcript);
        transcript.zero_ciphertext_proof_domain_separator();

        // extract the relevant scalar and Ristretto points from the input
        let P = elgamal_keypair.pubkey().get_point();
        let s = elgamal_keypair.secret().get_scalar();
        let D = ciphertext.handle.get_point();

        // generate a random masking factor that also serves as a nonce
        let mut y = random_scalar();
        let Y_P = (&y * P).compress();
        let Y_D = (&y * D).compress();

        // record Y in the transcript and receive a challenge scalar
        transcript.append_point(b"Y_P", &Y_P);
        transcript.append_point(b"Y_D", &Y_D);

        let c = transcript.challenge_scalar(b"c");

        // compute the masked secret key
        let z = &(&c * s) + &y;

        transcript.append_scalar(b"z", &z);
        let _w = transcript.challenge_scalar(b"w");

        // zeroize random scalar
        y.zeroize();

        Self { Y_P, Y_D, z }
    }

    /// Verifies a zero-ciphertext proof.
    ///
    /// * `elgamal_pubkey` - The ElGamal pubkey associated with the ciphertext to be proved
    /// * `ciphertext` - The main ElGamal ciphertext to be proved
    /// * `transcript` - The transcript that does the bookkeeping for the Fiat-Shamir heuristic
    pub fn verify(
        self,
        elgamal_pubkey: &ElGamalPubkey,
        ciphertext: &ElGamalCiphertext,
        transcript: &mut Transcript,
    ) -> Result<(), ZeroCiphertextProofVerificationError> {
        if elgamal_pubkey.get_point().is_identity()
            || ciphertext.commitment.get_point().is_identity()
            || ciphertext.handle.get_point().is_identity()
        {
            return Err(SigmaProofVerificationError::IdentityPoint.into());
        }

        Self::hash_context_into_transcript(elgamal_pubkey, ciphertext, transcript);
        transcript.zero_ciphertext_proof_domain_separator();

        // extract the relevant scalar and Ristretto points from the input
        let P = elgamal_pubkey.get_point();
        let C = ciphertext.commitment.get_point();
        let D = ciphertext.handle.get_point();

        // record Y in transcript and receive challenge scalars
        transcript.validate_and_append_point(b"Y_P", &self.Y_P)?;
        transcript.append_point(b"Y_D", &self.Y_D);

        let c = transcript.challenge_scalar(b"c");

        transcript.append_scalar(b"z", &self.z);
        let w = transcript.challenge_scalar(b"w"); // w used for batch verification

        let w_negated = -&w;

        // decompress Y or return verification error
        let Y_P = self
            .Y_P
            .decompress()
            .ok_or(SigmaProofVerificationError::Deserialization)?;
        let Y_D = self
            .Y_D
            .decompress()
            .ok_or(SigmaProofVerificationError::Deserialization)?;

        // check the required algebraic relation
        let check = RistrettoPoint::multiscalar_mul(
            vec![
                &self.z,            // z
                &(-&c),             // -c
                &(-&Scalar::ONE),   // -identity
                &(&w * &self.z),    // w * z
                &(&w_negated * &c), // -w * c
                &w_negated,         // -w
            ],
            vec![
                P,     // P
                &(*H), // H
                &Y_P,  // Y_P
                D,     // D
                C,     // C
                &Y_D,  // Y_D
            ],
        );

        if check.is_identity() {
            Ok(())
        } else {
            Err(SigmaProofVerificationError::AlgebraicRelation.into())
        }
    }

    fn hash_context_into_transcript(
        pubkey: &ElGamalPubkey,
        ciphertext: &ElGamalCiphertext,
        transcript: &mut Transcript,
    ) {
        transcript.append_message(b"pubkey", &pubkey.to_bytes());
        transcript.append_message(b"ciphertext", &ciphertext.to_bytes());
    }

    pub fn to_bytes(&self) -> [u8; ZERO_CIPHERTEXT_PROOF_LEN] {
        let mut buf = [0_u8; ZERO_CIPHERTEXT_PROOF_LEN];
        let mut chunks = buf.chunks_mut(UNIT_LEN);
        chunks.next().unwrap().copy_from_slice(self.Y_P.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.Y_D.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.z.as_bytes());
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZeroCiphertextProofVerificationError> {
        if bytes.len() != ZERO_CIPHERTEXT_PROOF_LEN {
            return Err(SigmaProofVerificationError::Deserialization.into());
        }

        let mut chunks = bytes.chunks(UNIT_LEN);
        let Y_P = ristretto_point_from_optional_slice(chunks.next())?;
        let Y_D = ristretto_point_from_optional_slice(chunks.next())?;
        let z = canonical_scalar_from_optional_slice(chunks.next())?;
        Ok(ZeroCiphertextProof { Y_P, Y_D, z })
    }
}

impl From<ZeroCiphertextProof> for PodZeroCiphertextProof {
    fn from(decoded_proof: ZeroCiphertextProof) -> Self {
        Self(decoded_proof.to_bytes())
    }
}

impl TryFrom<PodZeroCiphertextProof> for ZeroCiphertextProof {
    type Error = ZeroCiphertextProofVerificationError;

    fn try_from(pod_proof: PodZeroCiphertextProof) -> Result<Self, Self::Error> {
        Self::from_bytes(&pod_proof.0)
    }
}

#[cfg(test)]
// Some imports are only used by the default backend's known-answer tests.
#[cfg_attr(feature = "baby_jubjub_backend", allow(unused_imports))]
mod test {
    use {
        super::*,
        crate::{
            curve::identity_point_bytes,
            encryption::{
                elgamal::ElGamalKeypair,
                pedersen::{PedersenCommitment, PedersenOpening},
            },
        },
        solana_zk_sdk_pod::{
            encryption::elgamal::{PodElGamalCiphertext, PodElGamalPubkey},
            sigma_proofs::PodZeroCiphertextProof,
        },
        std::str::FromStr,
    };

    #[test]
    fn test_zero_ciphertext_proof_correctness() {
        let keypair = ElGamalKeypair::new_rand();

        let mut prover_transcript = Transcript::new_zk_elgamal_transcript(b"test");
        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"test");

        // general case: encryption of 0
        let elgamal_ciphertext = keypair.pubkey().encrypt(0_u64);
        let proof = ZeroCiphertextProof::new(&keypair, &elgamal_ciphertext, &mut prover_transcript);
        proof
            .verify(
                keypair.pubkey(),
                &elgamal_ciphertext,
                &mut verifier_transcript,
            )
            .unwrap();

        // general case: encryption of > 0
        let elgamal_ciphertext = keypair.pubkey().encrypt(1_u64);
        let proof = ZeroCiphertextProof::new(&keypair, &elgamal_ciphertext, &mut prover_transcript);
        assert!(proof
            .verify(
                keypair.pubkey(),
                &elgamal_ciphertext,
                &mut verifier_transcript
            )
            .is_err());

        assert_eq!(
            prover_transcript.challenge_scalar(b"test"),
            verifier_transcript.challenge_scalar(b"test"),
        )
    }

    #[test]
    fn test_zero_ciphertext_proof_identity_inputs() {
        let keypair = ElGamalKeypair::new_rand();

        let mut prover_transcript = Transcript::new_zk_elgamal_transcript(b"test");
        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"test");

        // All zero ciphertext
        let ciphertext = ElGamalCiphertext::from_bytes(
            &[identity_point_bytes(), identity_point_bytes()].concat(),
        )
        .unwrap();
        let proof = ZeroCiphertextProof::new(&keypair, &ciphertext, &mut prover_transcript);

        let result = proof.verify(keypair.pubkey(), &ciphertext, &mut verifier_transcript);
        assert_eq!(
            result.unwrap_err(),
            ZeroCiphertextProofVerificationError::from(SigmaProofVerificationError::IdentityPoint)
        );

        // Only commitment is zero
        let mut prover_transcript = Transcript::new_zk_elgamal_transcript(b"test");
        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"test");

        let zeroed_commitment = PedersenCommitment::from_bytes(&identity_point_bytes()).unwrap();
        let handle = keypair
            .pubkey()
            .decrypt_handle(&PedersenOpening::new_rand());
        let ciphertext = ElGamalCiphertext {
            commitment: zeroed_commitment,
            handle,
        };
        let proof = ZeroCiphertextProof::new(&keypair, &ciphertext, &mut prover_transcript);

        let result = proof.verify(keypair.pubkey(), &ciphertext, &mut verifier_transcript);
        assert_eq!(
            result.unwrap_err(),
            ZeroCiphertextProofVerificationError::from(SigmaProofVerificationError::IdentityPoint)
        );

        // Public key is zero
        let mut prover_transcript = Transcript::new_zk_elgamal_transcript(b"test");
        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"test");

        let public = ElGamalPubkey::try_from(identity_point_bytes().as_slice()).unwrap();
        let ciphertext = public.encrypt(0_u64);
        let proof = ZeroCiphertextProof::new(&keypair, &ciphertext, &mut prover_transcript);

        let result = proof.verify(&public, &ciphertext, &mut verifier_transcript);
        assert_eq!(
            result.unwrap_err(),
            ZeroCiphertextProofVerificationError::from(SigmaProofVerificationError::IdentityPoint)
        );
    }

    // Known-answer vector for the default Ristretto backend.
    #[cfg(not(feature = "baby_jubjub_backend"))]
    #[test]
    fn test_zero_ciphertext_proof_string() {
        let pubkey_str = "iKeujRa2kL82Az2fl7MXHYVMc0XJFoGZckD7LvPtSU8=";
        let pod_pubkey = PodElGamalPubkey::from_str(pubkey_str).unwrap();
        let pubkey: ElGamalPubkey = pod_pubkey.try_into().unwrap();

        let ciphertext_str = "crvDqbMD4OVe4mkuzqUJrhyblxTAu3vaUqMvfYuAHybADkpXli9m1zXHrvdpO1PfDQ6U/RHxLgr3XUvDg2sLBA==";
        let pod_ciphertext = PodElGamalCiphertext::from_str(ciphertext_str).unwrap();
        let ciphertext: ElGamalCiphertext = pod_ciphertext.try_into().unwrap();

        let proof_str = "fMibXtwhpBMr5FWg9CrBqlCrLq/cC2RmiwMpToMHxSyCI5AT+Ns4orbzcbqTiOJzF+tCgaJj+XCLXHk/YQLcQ4G+g3bppv3RDOLmGnVuyepMsSCVI4CGykTBqXb+ReQJ";
        let pod_proof = PodZeroCiphertextProof::from_str(proof_str).unwrap();
        let proof: ZeroCiphertextProof = pod_proof.try_into().unwrap();

        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"test");

        proof
            .verify(&pubkey, &ciphertext, &mut verifier_transcript)
            .unwrap();
    }
}
