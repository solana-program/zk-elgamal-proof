//! The ciphertext-ciphertext equality sigma proof system.
//!
//! The protocol guarantees computational soundness (by the hardness of discrete log) and perfect
//! zero-knowledge in the random oracle model.

use {
    crate::{
        curve::{
            ristretto::{CompressedRistretto, RistrettoPoint},
            scalar::Scalar,
            traits::{IsIdentity, MultiscalarMul, VartimeMultiscalarMul},
        },
        encryption::{
            elgamal::{ElGamalCiphertext, ElGamalKeypair, ElGamalPubkey},
            pedersen::{PedersenOpening, G, H},
        },
        random::random_scalar,
        sigma_proofs::{
            canonical_scalar_from_optional_slice,
            errors::{EqualityProofVerificationError, SigmaProofVerificationError},
            ristretto_point_from_optional_slice,
        },
        transcript::TranscriptProtocol,
    },
    merlin::Transcript,
    solana_zk_sdk_pod::{sigma_proofs::PodCiphertextCiphertextEqualityProof, UNIT_LEN},
    zeroize::Zeroize,
};

/// Byte length of a ciphertext-ciphertext equality proof.
const CIPHERTEXT_CIPHERTEXT_EQUALITY_PROOF_LEN: usize = UNIT_LEN * 7;

/// The ciphertext-ciphertext equality proof.
///
/// Contains all the elliptic curve and scalar components that make up the sigma protocol.
#[allow(non_snake_case)]
#[derive(Clone)]
pub struct CiphertextCiphertextEqualityProof {
    Y_0: CompressedRistretto,
    Y_1: CompressedRistretto,
    Y_2: CompressedRistretto,
    Y_3: CompressedRistretto,
    z_s: Scalar,
    z_x: Scalar,
    z_r: Scalar,
}

#[allow(non_snake_case)]
impl CiphertextCiphertextEqualityProof {
    /// Creates a ciphertext-ciphertext equality proof.
    ///
    /// This function is randomized. It samples scalars internally using operating system randomness.
    ///
    /// * `first_keypair` - The ElGamal keypair associated with the first ciphertext to be proved
    /// * `second_pubkey` - The ElGamal pubkey associated with the second ElGamal ciphertext
    /// * `first_ciphertext` - The first ElGamal ciphertext for which the prover knows a
    ///   decryption key for
    /// * `second_ciphertext` - The second ElGamal ciphertext for which the prover knows an opening
    ///   for
    /// * `second_opening` - The opening (randomness) associated with the second ElGamal ciphertext
    /// * `amount` - The message associated with the ElGamal ciphertext and Pedersen commitment
    /// * `transcript` - The transcript that does the bookkeeping for the Fiat-Shamir heuristic
    pub fn new(
        first_keypair: &ElGamalKeypair,
        second_pubkey: &ElGamalPubkey,
        first_ciphertext: &ElGamalCiphertext,
        second_ciphertext: &ElGamalCiphertext,
        second_opening: &PedersenOpening,
        amount: u64,
        transcript: &mut Transcript,
    ) -> Self {
        Self::hash_context_into_transcript(
            first_keypair.pubkey(),
            second_pubkey,
            first_ciphertext,
            second_ciphertext,
            transcript,
        );
        transcript.ciphertext_ciphertext_equality_proof_domain_separator();

        // extract the relevant scalar and Ristretto points from the inputs
        let P_first = first_keypair.pubkey().get_point();
        let D_first = first_ciphertext.handle.get_point();
        let P_second = second_pubkey.get_point();

        let s = first_keypair.secret().get_scalar();
        let mut x = Scalar::from(amount);
        let r = second_opening.get_scalar();

        // generate random masking factors that also serves as nonces
        let mut y_s = random_scalar();
        let mut y_x = random_scalar();
        let mut y_r = random_scalar();

        let Y_0 = (&y_s * P_first).compress();
        let Y_1 = RistrettoPoint::multiscalar_mul(vec![&y_x, &y_s], vec![&G, D_first]).compress();
        let Y_2 = RistrettoPoint::multiscalar_mul(vec![&y_x, &y_r], vec![&G, &(*H)]).compress();
        let Y_3 = (&y_r * P_second).compress();

        // record masking factors in the transcript
        transcript.append_point(b"Y_0", &Y_0);
        transcript.append_point(b"Y_1", &Y_1);
        transcript.append_point(b"Y_2", &Y_2);
        transcript.append_point(b"Y_3", &Y_3);

        let c = transcript.challenge_scalar(b"c");

        // compute the masked values
        let z_s = &(&c * s) + &y_s;
        let z_x = &(&c * &x) + &y_x;
        let z_r = &(&c * r) + &y_r;

        // compute challenge `w` for consistency with verification
        transcript.append_scalar(b"z_s", &z_s);
        transcript.append_scalar(b"z_x", &z_x);
        transcript.append_scalar(b"z_r", &z_r);
        let _w = transcript.challenge_scalar(b"w");

        // zeroize all sensitive non-reference variables
        x.zeroize();
        y_s.zeroize();
        y_x.zeroize();
        y_r.zeroize();

        CiphertextCiphertextEqualityProof {
            Y_0,
            Y_1,
            Y_2,
            Y_3,
            z_s,
            z_x,
            z_r,
        }
    }

    /// Verifies a ciphertext-ciphertext equality proof.
    ///
    /// * `first_pubkey` - The ElGamal pubkey associated with the first ciphertext to be proved
    /// * `second_pubkey` - The ElGamal pubkey associated with the second ciphertext to be proved
    /// * `first_ciphertext` - The first ElGamal ciphertext to be proved
    /// * `second_ciphertext` - The second ElGamal ciphertext to be proved
    /// * `transcript` - The transcript that does the bookkeeping for the Fiat-Shamir heuristic
    pub fn verify(
        self,
        first_pubkey: &ElGamalPubkey,
        second_pubkey: &ElGamalPubkey,
        first_ciphertext: &ElGamalCiphertext,
        second_ciphertext: &ElGamalCiphertext,
        transcript: &mut Transcript,
    ) -> Result<(), EqualityProofVerificationError> {
        // Reject if any public key or the first ciphertext is the identity point.
        // The second ciphertext is allowed to be the identity point, as this is
        // a common state in Token-2022.
        if first_pubkey.get_point().is_identity()
            || second_pubkey.get_point().is_identity()
            || first_ciphertext.commitment.get_point().is_identity()
            || first_ciphertext.handle.get_point().is_identity()
        {
            return Err(SigmaProofVerificationError::IdentityPoint.into());
        }

        Self::hash_context_into_transcript(
            first_pubkey,
            second_pubkey,
            first_ciphertext,
            second_ciphertext,
            transcript,
        );
        transcript.ciphertext_ciphertext_equality_proof_domain_separator();

        // extract the relevant scalar and Ristretto points from the inputs
        let P_first = first_pubkey.get_point();
        let C_first = first_ciphertext.commitment.get_point();
        let D_first = first_ciphertext.handle.get_point();

        let P_second = second_pubkey.get_point();
        let C_second = second_ciphertext.commitment.get_point();
        let D_second = second_ciphertext.handle.get_point();

        // include Y_0, Y_1, Y_2 to transcript and extract challenges
        transcript.validate_and_append_point(b"Y_0", &self.Y_0)?;
        transcript.validate_and_append_point(b"Y_1", &self.Y_1)?;
        transcript.validate_and_append_point(b"Y_2", &self.Y_2)?;
        transcript.validate_and_append_point(b"Y_3", &self.Y_3)?;

        let c = transcript.challenge_scalar(b"c");

        transcript.append_scalar(b"z_s", &self.z_s);
        transcript.append_scalar(b"z_x", &self.z_x);
        transcript.append_scalar(b"z_r", &self.z_r);
        let w = transcript.challenge_scalar(b"w"); // w used for batch verification
        let ww = &w * &w;
        let www = &w * &ww;

        let w_negated = -&w;
        let ww_negated = -&ww;
        let www_negated = -&www;

        // check that the required algebraic condition holds
        let Y_0 = self
            .Y_0
            .decompress()
            .ok_or(SigmaProofVerificationError::Deserialization)?;
        let Y_1 = self
            .Y_1
            .decompress()
            .ok_or(SigmaProofVerificationError::Deserialization)?;
        let Y_2 = self
            .Y_2
            .decompress()
            .ok_or(SigmaProofVerificationError::Deserialization)?;
        let Y_3 = self
            .Y_3
            .decompress()
            .ok_or(SigmaProofVerificationError::Deserialization)?;

        let check = RistrettoPoint::vartime_multiscalar_mul(
            vec![
                &self.z_s,            // z_s
                &(-&c),               // -c
                &(-&Scalar::ONE),     // -identity
                &(&w * &self.z_x),    // w * z_x
                &(&w * &self.z_s),    // w * z_s
                &(&w_negated * &c),   // -w * c
                &w_negated,           // -w
                &(&ww * &self.z_x),   // ww * z_x
                &(&ww * &self.z_r),   // ww * z_r
                &(&ww_negated * &c),  // -ww * c
                &ww_negated,          // -ww
                &(&www * &self.z_r),  // www * z_r
                &(&www_negated * &c), // -www * c
                &www_negated,
            ],
            vec![
                P_first,  // P_first
                &(*H),    // H
                &Y_0,     // Y_0
                &G,       // G
                D_first,  // D_first
                C_first,  // C_first
                &Y_1,     // Y_1
                &G,       // G
                &(*H),    // H
                C_second, // C_second
                &Y_2,     // Y_2
                P_second, // P_second
                D_second, // D_second
                &Y_3,     // Y_3
            ],
        );

        if check.is_identity() {
            Ok(())
        } else {
            Err(SigmaProofVerificationError::AlgebraicRelation.into())
        }
    }

    fn hash_context_into_transcript(
        first_pubkey: &ElGamalPubkey,
        second_pubkey: &ElGamalPubkey,
        first_ciphertext: &ElGamalCiphertext,
        second_ciphertext: &ElGamalCiphertext,
        transcript: &mut Transcript,
    ) {
        transcript.append_message(b"first-pubkey", &first_pubkey.to_bytes());
        transcript.append_message(b"second-pubkey", &second_pubkey.to_bytes());
        transcript.append_message(b"first-ciphertext", &first_ciphertext.to_bytes());
        transcript.append_message(b"second-ciphertext", &second_ciphertext.to_bytes());
    }

    pub fn to_bytes(&self) -> [u8; CIPHERTEXT_CIPHERTEXT_EQUALITY_PROOF_LEN] {
        let mut buf = [0_u8; CIPHERTEXT_CIPHERTEXT_EQUALITY_PROOF_LEN];
        let mut chunks = buf.chunks_mut(UNIT_LEN);

        chunks.next().unwrap().copy_from_slice(self.Y_0.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.Y_1.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.Y_2.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.Y_3.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.z_s.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.z_x.as_bytes());
        chunks.next().unwrap().copy_from_slice(self.z_r.as_bytes());

        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, EqualityProofVerificationError> {
        if bytes.len() != CIPHERTEXT_CIPHERTEXT_EQUALITY_PROOF_LEN {
            return Err(SigmaProofVerificationError::Deserialization.into());
        }

        let mut chunks = bytes.chunks(UNIT_LEN);

        let Y_0 = ristretto_point_from_optional_slice(chunks.next())?;
        let Y_1 = ristretto_point_from_optional_slice(chunks.next())?;
        let Y_2 = ristretto_point_from_optional_slice(chunks.next())?;
        let Y_3 = ristretto_point_from_optional_slice(chunks.next())?;
        let z_s = canonical_scalar_from_optional_slice(chunks.next())?;
        let z_x = canonical_scalar_from_optional_slice(chunks.next())?;
        let z_r = canonical_scalar_from_optional_slice(chunks.next())?;

        Ok(CiphertextCiphertextEqualityProof {
            Y_0,
            Y_1,
            Y_2,
            Y_3,
            z_s,
            z_x,
            z_r,
        })
    }
}

impl From<CiphertextCiphertextEqualityProof> for PodCiphertextCiphertextEqualityProof {
    fn from(decoded_proof: CiphertextCiphertextEqualityProof) -> Self {
        Self(decoded_proof.to_bytes())
    }
}

impl TryFrom<PodCiphertextCiphertextEqualityProof> for CiphertextCiphertextEqualityProof {
    type Error = EqualityProofVerificationError;

    fn try_from(pod_proof: PodCiphertextCiphertextEqualityProof) -> Result<Self, Self::Error> {
        Self::from_bytes(&pod_proof.0)
    }
}

#[cfg(test)]
// Some imports are only used by the default backend's known-answer tests.
#[cfg_attr(feature = "baby_jubjub_backend", allow(unused_imports))]
mod test {
    use {
        super::*,
        solana_zk_sdk_pod::{
            encryption::elgamal::{PodElGamalCiphertext, PodElGamalPubkey},
            sigma_proofs::PodCiphertextCiphertextEqualityProof,
        },
        std::str::FromStr,
    };

    #[test]
    fn test_ciphertext_ciphertext_equality_proof_correctness() {
        // success case
        let first_keypair = ElGamalKeypair::new_rand();
        let second_keypair = ElGamalKeypair::new_rand();
        let message: u64 = 55;

        let first_ciphertext = first_keypair.pubkey().encrypt(message);

        let second_opening = PedersenOpening::new_rand();
        let second_ciphertext = second_keypair
            .pubkey()
            .encrypt_with(message, &second_opening);

        let mut prover_transcript = Transcript::new_zk_elgamal_transcript(b"Test");
        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"Test");

        let proof = CiphertextCiphertextEqualityProof::new(
            &first_keypair,
            second_keypair.pubkey(),
            &first_ciphertext,
            &second_ciphertext,
            &second_opening,
            message,
            &mut prover_transcript,
        );

        proof
            .verify(
                first_keypair.pubkey(),
                second_keypair.pubkey(),
                &first_ciphertext,
                &second_ciphertext,
                &mut verifier_transcript,
            )
            .unwrap();

        // fail case: encrypted and committed messages are different
        let first_message: u64 = 55;
        let second_message: u64 = 77;

        let first_ciphertext = first_keypair.pubkey().encrypt(first_message);

        let second_opening = PedersenOpening::new_rand();
        let second_ciphertext = second_keypair
            .pubkey()
            .encrypt_with(second_message, &second_opening);

        let mut prover_transcript = Transcript::new_zk_elgamal_transcript(b"Test");
        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"Test");

        let proof = CiphertextCiphertextEqualityProof::new(
            &first_keypair,
            second_keypair.pubkey(),
            &first_ciphertext,
            &second_ciphertext,
            &second_opening,
            message,
            &mut prover_transcript,
        );

        assert!(proof
            .verify(
                first_keypair.pubkey(),
                second_keypair.pubkey(),
                &first_ciphertext,
                &second_ciphertext,
                &mut verifier_transcript
            )
            .is_err());

        assert_eq!(
            prover_transcript.challenge_scalar(b"test"),
            verifier_transcript.challenge_scalar(b"test"),
        )
    }

    // Known-answer vector for the default Ristretto backend.
    #[cfg(not(feature = "baby_jubjub_backend"))]
    #[test]
    fn test_ciphertext_ciphertext_equality_proof_string() {
        let first_pubkey_str = "GIKnIiKI6A6BbzxToDRqzotS8CyzKZbQzvYMkk1WQjs=";
        let pod_first_pubkey = PodElGamalPubkey::from_str(first_pubkey_str).unwrap();
        let first_pubkey: ElGamalPubkey = pod_first_pubkey.try_into().unwrap();

        let second_pubkey_str = "Iph2rhdueZ+zu80qqol50HpCDSZUi8Dsnj5HgG1SLxo=";
        let pod_second_pubkey = PodElGamalPubkey::from_str(second_pubkey_str).unwrap();
        let second_pubkey: ElGamalPubkey = pod_second_pubkey.try_into().unwrap();

        let first_ciphertext_str = "JN53y4eNNDlLVT9/K1RaEmduNZGes/8tJYN9IxI6519cyvae5bOZEEGWeHmxaTRwV/84/yw54AdezYWIl1KDeg==";
        let pod_first_ciphertext = PodElGamalCiphertext::from_str(first_ciphertext_str).unwrap();
        let first_ciphertext: ElGamalCiphertext = pod_first_ciphertext.try_into().unwrap();

        let second_ciphertext_str = "Vl51YOwSgLntr5MKMV9pTeRYzfnaCinVc/P7MSzggGRO7kkmtm3mmwG+aRrb2jSrCrW/570S/5euiEVV7Lg0dQ==";
        let pod_second_ciphertext = PodElGamalCiphertext::from_str(second_ciphertext_str).unwrap();
        let second_ciphertext: ElGamalCiphertext = pod_second_ciphertext.try_into().unwrap();

        let proof_str = "ij/fhClZeoguA0RvwPqbzU0Df3lqWwZgQdOLCiRmq2KA79t4/EOaHeWlXNugCRDC/SMdbVLt1k32Ko3P3BjNA7zXoI19g4ex61/UGL4+ScL9xpcsJRVheqFENxhbZjZ7CLRWXkYAl+UvVcvHjSuO2bVHPpuHBoBONlUt5rP5K2cxrg1sgH7wXvrV2cMEtZOqA9MQ0WYemEb2N9c77BycArJgGc/wlRu58VygHmbEuwbmWsrfc1xdpjb5LFSBuaoEeCvywXJmR7iL9JgfkIhvv//jvDCeK6BkqsfStocFrQQ=";
        let pod_proof = PodCiphertextCiphertextEqualityProof::from_str(proof_str).unwrap();
        let proof: CiphertextCiphertextEqualityProof = pod_proof.try_into().unwrap();

        let mut verifier_transcript = Transcript::new_zk_elgamal_transcript(b"Test");

        proof
            .verify(
                &first_pubkey,
                &second_pubkey,
                &first_ciphertext,
                &second_ciphertext,
                &mut verifier_transcript,
            )
            .unwrap();
    }
}
