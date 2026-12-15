//! Confidential balances key derivation.
//!
//! Derives the `(ElGamalKeypair, AeKey)` pair used by the Token-2022
//! confidential-balances extension from a single source of input key material
//! via a unified HKDF-SHA512 (RFC 5869) chain. The salt, info strings, and
//! signing message are protocol-identified (`solana-conf-bal/v1`) so that
//! independent reimplementations on any platform derive byte-identical keys.
//!
//! Callers have four entry points:
//!
//! - [`derive_confidential_keys`]: the standard derivation. Sign
//!   [`STANDARD_DERIVATION_MESSAGE`] once with a Solana `Signer`, derive both
//!   keys. Keys are bound to the signing wallet alone and match what every
//!   other standard client derives for the same wallet.
//! - [`derive_confidential_keys_with_seed`]: non-standard, finer-grained
//!   keying for callers that scope keys with a `public_seed` (single-signer
//!   PDA wallets via [`pda_wallet_public_seed`], custom schemes). Keys derived
//!   with a non-empty seed will not match other clients' standard keys.
//! - [`derive_confidential_keys_from_signature`]: when the caller already
//!   holds a signature over the canonical message (e.g. produced via a
//!   wallet-adapter signing flow or a KMS deterministic-sign call).
//! - [`derive_confidential_keys_from_ikm`]: when the caller has raw input
//!   key material from any other source (WebAuthn PRF output, Secure Enclave
//!   HMAC output, KMS `GenerateMac` output, a BIP39 seed, or HKDF over an
//!   Ed25519 seed).
//!
//! The shared HKDF chain is:
//!
//! ```text
//! prk         = HKDF-SHA512-Extract(salt = HKDF_SALT, ikm = adapter_output)
//! ae_key      = HKDF-Expand(prk, info = AE_HKDF_INFO,      L = 16)
//! elgamal_sk  = Scalar::from_bytes_mod_order_wide(
//!                   HKDF-Expand(prk, info = ELGAMAL_HKDF_INFO, L = 64)
//!               )
//! ```
//!
//! The standard is wallet-level keying with no seed: [`derive_confidential_keys`]
//! signs the constant [`STANDARD_DERIVATION_MESSAGE`], so one wallet maps to one
//! ElGamal keypair and one AES key across all mints and token accounts, and
//! every standard client (Token-2022 JavaScript/Rust/CLI, solana-go, this
//! crate) derives the same bytes for the same wallet. The seeded path exists only for schemes that
//! genuinely need scoped keys, at the cost of that cross-client agreement.
//!
//! Wallet guidance: expose derivation through a dedicated API and refuse to sign
//! messages starting with `solana-conf-bal/v1` through generic `signMessage`:
//! a signature over the derivation message is equivalent to handing out the
//! decryption keys.

use {
    crate::{
        curve::scalar::Scalar,
        encryption::{
            auth_encryption::AeKey,
            elgamal::{ElGamalKeypair, ElGamalSecretKey},
        },
        errors::ElGamalError,
    },
    hkdf::Hkdf,
    sha2::Sha512,
    solana_signature::Signature,
    solana_signer::Signer,
    solana_zk_sdk_pod::encryption::AE_KEY_LEN,
    std::error,
    subtle::ConstantTimeEq,
    zeroize::Zeroizing,
};

/// HKDF salt for the confidential-balances key derivation. Identifies the
/// protocol, not the implementation: independent reimplementations on any
/// platform derive byte-identical keys from this constant.
pub const HKDF_SALT: &[u8] = b"solana-conf-bal/v1";

/// HKDF info string for the AES (`decryptable_available_balance` fast-path)
/// key.
pub const AE_HKDF_INFO: &[u8] = b"ae";

/// HKDF info string for the ElGamal secret scalar.
pub const ELGAMAL_HKDF_INFO: &[u8] = b"elgamal";

/// The standard derivation message: what a wallet signs to derive its
/// confidential-balances keys via [`derive_confidential_keys`]. Equal to
/// [`confidential_derivation_message`] with an empty seed, i.e. the constant
/// bytes `solana-conf-bal/v1`.
///
/// Wallets SHOULD recognize these exact bytes, expose the signature only
/// through a dedicated key-derivation API, and refuse any generic
/// `signMessage` request whose message starts with this prefix: the resulting
/// signature is the input key material for the wallet's confidential-balance
/// decryption keys.
pub const STANDARD_DERIVATION_MESSAGE: &[u8] = HKDF_SALT;

/// Byte length of a Solana address or pubkey field in a PDA-wallet public seed.
pub const PDA_WALLET_PUBLIC_SEED_FIELD_LEN: usize = 32;

/// Byte length of the canonical PDA-wallet public seed.
pub const PDA_WALLET_PUBLIC_SEED_LEN: usize = PDA_WALLET_PUBLIC_SEED_FIELD_LEN * 4;

/// Minimum acceptable IKM length when calling
/// [`derive_confidential_keys_from_ikm`] directly. Matches the
/// `ELGAMAL_SECRET_KEY_LEN` floor used elsewhere in the SDK.
const MINIMUM_IKM_LEN: usize = 32;

/// Maximum acceptable IKM length when calling
/// [`derive_confidential_keys_from_ikm`] directly.
const MAXIMUM_IKM_LEN: usize = 65535;

/// The canonical confidential-balances derivation message: `HKDF_SALT || public_seed`.
///
/// This single message is the input to every signing-style adapter: it is what an
/// Ed25519 `Signer` signs and what a WebAuthn passkey evaluates as its PRF input.
/// With an empty seed it equals [`STANDARD_DERIVATION_MESSAGE`], the standard
/// wallet-level derivation. A non-empty seed is the non-standard, scoped path
/// used by [`derive_confidential_keys_with_seed`].
///
/// WebAuthn note: browsers apply the mandatory `SHA-256("WebAuthn PRF" || 0x00 || input)`
/// prefixing before the authenticator, so this message is passed to `prf.eval` as-is.
/// Non-browser / direct-CTAP `hmac-secret` consumers MUST reproduce that prefixing over
/// this message to derive byte-identical keys.
pub fn confidential_derivation_message(public_seed: &[u8]) -> Vec<u8> {
    [HKDF_SALT, public_seed].concat()
}

/// Returns the canonical `public_seed` for single-signer PDA wallet accounts.
///
/// The seed binds the confidential-balance keys to the wallet program, wallet
/// PDA, mint, and concrete token account:
///
/// ```text
/// program_id || wallet_pda || mint || token_account
/// ```
///
/// Use this output as the `public_seed` for [`confidential_derivation_message`],
/// [`derive_confidential_keys_with_seed`], or the wasm
/// `ConfidentialKeys.prfInputWithSeed` passkey path.
pub fn pda_wallet_public_seed(
    program_id: &[u8; PDA_WALLET_PUBLIC_SEED_FIELD_LEN],
    wallet_pda: &[u8; PDA_WALLET_PUBLIC_SEED_FIELD_LEN],
    mint: &[u8; PDA_WALLET_PUBLIC_SEED_FIELD_LEN],
    token_account: &[u8; PDA_WALLET_PUBLIC_SEED_FIELD_LEN],
) -> [u8; PDA_WALLET_PUBLIC_SEED_LEN] {
    let mut seed = [0u8; PDA_WALLET_PUBLIC_SEED_LEN];
    seed[0..32].copy_from_slice(program_id);
    seed[32..64].copy_from_slice(wallet_pda);
    seed[64..96].copy_from_slice(mint);
    seed[96..128].copy_from_slice(token_account);
    seed
}

/// the standard confidential-balances derivation: signs
/// [`STANDARD_DERIVATION_MESSAGE`] once with `signer` and derives the key pair
/// from that single signature.
///
/// The keys are bound to `signer`'s wallet alone (one ElGamal keypair and one
/// AES key across all of the wallet's mints and token accounts) and are
/// byte-identical to what every other standard client (Token-2022
/// JavaScript/Rust/CLI, solana-go) derives for the same wallet.
pub fn derive_confidential_keys(
    signer: &dyn Signer,
) -> Result<(ElGamalKeypair, AeKey), Box<dyn error::Error>> {
    derive_confidential_keys_with_seed(signer, b"")
}

/// Non-standard, scoped derivation: signs the canonical derivation message for
/// `public_seed` and derives the confidential-balances key pair.
///
/// The signed message is [`confidential_derivation_message`]. Use this only
/// for schemes that genuinely need keys scoped more finely than the wallet:
/// single-signer PDA wallets ([`pda_wallet_public_seed`]) or custom
/// application keying. Keys derived with a non-empty seed will NOT match the
/// standard keys other clients derive for the same wallet; for the standard
/// wallet-level keys use [`derive_confidential_keys`].
pub fn derive_confidential_keys_with_seed(
    signer: &dyn Signer,
    public_seed: &[u8],
) -> Result<(ElGamalKeypair, AeKey), Box<dyn error::Error>> {
    let message = confidential_derivation_message(public_seed);
    let signature = signer.try_sign_message(&message)?;
    derive_confidential_keys_from_signature(&signature).map_err(Into::into)
}

/// Derives the confidential-balances key pair from a precomputed signature
/// over the canonical derivation message.
///
/// Rejects the default (all-zero) signature: some `Signer` implementations
/// return it instead of raising an error, and the resulting keys would be predictable.
pub fn derive_confidential_keys_from_signature(
    signature: &Signature,
) -> Result<(ElGamalKeypair, AeKey), ElGamalError> {
    if bool::from(signature.as_ref().ct_eq(Signature::default().as_ref())) {
        return Err(ElGamalError::DefaultSignatureRejected);
    }
    derive_confidential_keys_from_ikm(signature.as_ref())
}

/// Derives the confidential-balances key pair from raw input key material.
///
/// This is the universal entry point used by non-`Signer` adapters (WebAuthn
/// PRF, Secure Enclave HMAC, KMS HMAC, direct HKDF over an Ed25519 seed,
/// BIP39 mnemonic seed, etc.).
pub fn derive_confidential_keys_from_ikm(
    ikm: &[u8],
) -> Result<(ElGamalKeypair, AeKey), ElGamalError> {
    if ikm.len() < MINIMUM_IKM_LEN {
        return Err(ElGamalError::SeedLengthTooShort);
    }
    if ikm.len() > MAXIMUM_IKM_LEN {
        return Err(ElGamalError::SeedLengthTooLong);
    }

    let hkdf = Hkdf::<Sha512>::new(Some(HKDF_SALT), ikm);

    let mut ae_bytes = Zeroizing::new([0u8; AE_KEY_LEN]);
    hkdf.expand(AE_HKDF_INFO, ae_bytes.as_mut_slice())
        .map_err(|_| ElGamalError::SecretKeyDeserialization)?;
    let ae_key = AeKey::from(*ae_bytes);

    let mut elgamal_wide = Zeroizing::new([0u8; 64]);
    hkdf.expand(ELGAMAL_HKDF_INFO, elgamal_wide.as_mut_slice())
        .map_err(|_| ElGamalError::SecretKeyDeserialization)?;
    let elgamal_secret = ElGamalSecretKey::from(Scalar::from_bytes_mod_order_wide(&elgamal_wide));

    Ok((ElGamalKeypair::new(elgamal_secret), ae_key))
}

#[cfg(test)]
mod tests {
    use {
        super::*, crate::encryption::elgamal::ElGamalPubkey, solana_address::Address,
        solana_keypair::Keypair,
    };

    #[test]
    fn test_derive_confidential_keys_determinism() {
        let keypair = Keypair::new();
        let public_seed = [0x11u8; 32];

        let (kp_a, ae_a) = derive_confidential_keys_with_seed(&keypair, &public_seed).unwrap();
        let (kp_b, ae_b) = derive_confidential_keys_with_seed(&keypair, &public_seed).unwrap();

        assert_eq!(kp_a.secret().as_bytes(), kp_b.secret().as_bytes());
        assert_eq!(
            <[u8; AE_KEY_LEN]>::from(&ae_a),
            <[u8; AE_KEY_LEN]>::from(&ae_b)
        );
    }

    #[test]
    fn test_derive_confidential_keys_distinct_signers() {
        let kp1 = Keypair::new();
        let kp2 = Keypair::new();

        let (elgamal1, ae1) =
            derive_confidential_keys_with_seed(&kp1, Address::default().as_ref()).unwrap();
        let (elgamal2, ae2) =
            derive_confidential_keys_with_seed(&kp2, Address::default().as_ref()).unwrap();

        assert_ne!(elgamal1.secret().as_bytes(), elgamal2.secret().as_bytes());
        assert_ne!(
            <[u8; AE_KEY_LEN]>::from(&ae1),
            <[u8; AE_KEY_LEN]>::from(&ae2)
        );
    }

    #[test]
    fn test_derive_confidential_keys_signer_matches_signature() {
        // `derive_confidential_keys` and `_from_signature` over the
        // wallet-produced signature must yield byte-identical keys.
        let keypair = Keypair::new();
        let public_seed = [0x22u8; 32];

        let (kp_signer, ae_signer) =
            derive_confidential_keys_with_seed(&keypair, &public_seed).unwrap();

        let message = confidential_derivation_message(&public_seed);
        let sig = keypair.sign_message(&message);
        let (kp_sig, ae_sig) = derive_confidential_keys_from_signature(&sig).unwrap();

        assert_eq!(kp_signer.secret().as_bytes(), kp_sig.secret().as_bytes());
        assert_eq!(
            <[u8; AE_KEY_LEN]>::from(&ae_signer),
            <[u8; AE_KEY_LEN]>::from(&ae_sig)
        );
    }

    // Known-answer vector for the default Ristretto backend.
    #[cfg(not(feature = "baby_jubjub_backend"))]
    #[test]
    fn test_derive_confidential_keys_standard_vector() {
        // Canonical cross-SDK vector for the standard (wallet-level, no seed)
        // path. The same inputs and outputs are pinned in the Go port
        // (solana-go zkencryption kdf_vectors.json, `keypair_a_empty_seed`)
        // and the Token-2022 JS client tests; drift in any implementation
        // fails that implementation's CI.
        let signer_seed: [u8; 32] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
            0xdd, 0xee, 0xff, 0x00,
        ];
        let keypair = Keypair::new_from_array(signer_seed);

        let (kp, ae) = derive_confidential_keys(&keypair).unwrap();

        let expected_ae: [u8; AE_KEY_LEN] = [
            0x64, 0x17, 0xee, 0xdb, 0xcb, 0xe9, 0xc6, 0x4a, 0x72, 0x39, 0x57, 0x19, 0xec, 0x98,
            0xcf, 0x6b,
        ];
        let expected_elgamal: [u8; 32] = [
            0xbe, 0x5c, 0xce, 0x95, 0x1f, 0x42, 0xa2, 0xa8, 0x67, 0x7d, 0x1a, 0x56, 0xf0, 0x3a,
            0xae, 0x7b, 0xff, 0x79, 0x5b, 0x38, 0xcf, 0x1c, 0x56, 0xc8, 0xcf, 0x3a, 0x4d, 0xae,
            0x7d, 0x60, 0xe2, 0x05,
        ];

        assert_eq!(<[u8; AE_KEY_LEN]>::from(&ae), expected_ae);
        assert_eq!(kp.secret().as_bytes(), &expected_elgamal);
    }

    #[test]
    fn test_derive_confidential_keys_standard_matches_empty_seed() {
        // The no-seed standard entry point, the seeded path with an empty
        // seed, and `_from_signature` over STANDARD_DERIVATION_MESSAGE must
        // all produce the same keys.
        let keypair = Keypair::new();

        let (kp_std, ae_std) = derive_confidential_keys(&keypair).unwrap();
        let (kp_seeded, ae_seeded) = derive_confidential_keys_with_seed(&keypair, b"").unwrap();

        let sig = keypair.sign_message(STANDARD_DERIVATION_MESSAGE);
        let (kp_sig, ae_sig) = derive_confidential_keys_from_signature(&sig).unwrap();

        assert_eq!(kp_std.secret().as_bytes(), kp_seeded.secret().as_bytes());
        assert_eq!(kp_std.secret().as_bytes(), kp_sig.secret().as_bytes());
        assert_eq!(
            <[u8; AE_KEY_LEN]>::from(&ae_std),
            <[u8; AE_KEY_LEN]>::from(&ae_seeded)
        );
        assert_eq!(
            <[u8; AE_KEY_LEN]>::from(&ae_std),
            <[u8; AE_KEY_LEN]>::from(&ae_sig)
        );
        assert_eq!(
            STANDARD_DERIVATION_MESSAGE,
            confidential_derivation_message(b"").as_slice()
        );
    }

    #[test]
    fn test_confidential_derivation_message_format() {
        // The canonical message is `HKDF_SALT || public_seed`, the single
        // input shared by the Ed25519 signing path and the WebAuthn PRF path.
        let public_seed = [0x44u8; 32];
        let message = confidential_derivation_message(&public_seed);
        assert_eq!(message, [HKDF_SALT, public_seed.as_ref()].concat());
        assert!(message.starts_with(b"solana-conf-bal/v1"));
        assert!(message.ends_with(&public_seed));
    }

    #[test]
    fn test_pda_wallet_public_seed_format() {
        let program_id = [0x11u8; 32];
        let wallet_pda = [0x22u8; 32];
        let mint = [0x33u8; 32];
        let token_account = [0x44u8; 32];

        let seed = pda_wallet_public_seed(&program_id, &wallet_pda, &mint, &token_account);

        assert_eq!(seed.len(), PDA_WALLET_PUBLIC_SEED_LEN);
        assert_eq!(&seed[0..32], &program_id);
        assert_eq!(&seed[32..64], &wallet_pda);
        assert_eq!(&seed[64..96], &mint);
        assert_eq!(&seed[96..128], &token_account);
    }

    #[test]
    fn test_pda_wallet_public_seed_derivation_message_format() {
        let seed = pda_wallet_public_seed(&[1u8; 32], &[2u8; 32], &[3u8; 32], &[4u8; 32]);
        let message = confidential_derivation_message(&seed);

        assert!(message.starts_with(HKDF_SALT));
        assert_eq!(&message[HKDF_SALT.len()..], &seed);
        assert_eq!(message.len(), HKDF_SALT.len() + PDA_WALLET_PUBLIC_SEED_LEN);
    }

    // Known-answer vector for the default Ristretto backend.
    #[cfg(not(feature = "baby_jubjub_backend"))]
    #[test]
    fn test_derive_confidential_keys_from_ikm_known_vector() {
        // Canonical test vector for the unified HKDF-SHA512 spine.
        //
        // Inputs:
        //   ikm  = [0x42; 64]    (e.g. a 64-byte Ed25519 signature filled with 0x42)
        //   salt = b"solana-conf-bal/v1"
        //   info = b"ae" (for AeKey) or b"elgamal" (for ElGamal scalar wide)
        let ikm = [0x42u8; 64];
        let (kp, ae) = derive_confidential_keys_from_ikm(&ikm).unwrap();

        let expected_ae: [u8; AE_KEY_LEN] = [
            0x1b, 0x29, 0x77, 0x8a, 0x34, 0x93, 0xda, 0xb2, 0x18, 0xc2, 0x4e, 0x87, 0x14, 0x4b,
            0xe4, 0x3d,
        ];
        let expected_elgamal: [u8; 32] = [
            0x71, 0x6d, 0x24, 0x31, 0xfa, 0x74, 0xfc, 0x1c, 0x48, 0xff, 0xb9, 0xb9, 0x97, 0x2b,
            0x0b, 0xe2, 0xf0, 0xb2, 0x9a, 0xb7, 0x55, 0x08, 0x1f, 0x2e, 0xa3, 0x5d, 0x3c, 0x74,
            0xf4, 0x42, 0x19, 0x0e,
        ];

        assert_eq!(
            <[u8; AE_KEY_LEN]>::from(&ae),
            expected_ae,
            "AeKey HKDF vector drift; computed {:02x?}",
            <[u8; AE_KEY_LEN]>::from(&ae)
        );
        assert_eq!(
            kp.secret().as_bytes(),
            &expected_elgamal,
            "ElGamal HKDF vector drift; computed {:02x?}",
            kp.secret().as_bytes()
        );
    }

    #[test]
    fn test_derive_confidential_keys_from_ikm_rejects_short() {
        let too_short = vec![0u8; MINIMUM_IKM_LEN - 1];
        assert!(matches!(
            derive_confidential_keys_from_ikm(&too_short),
            Err(ElGamalError::SeedLengthTooShort)
        ));
    }

    #[test]
    fn test_derive_confidential_keys_from_ikm_rejects_long() {
        let too_long = vec![0u8; MAXIMUM_IKM_LEN + 1];
        assert!(matches!(
            derive_confidential_keys_from_ikm(&too_long),
            Err(ElGamalError::SeedLengthTooLong)
        ));
    }

    #[test]
    fn test_derive_confidential_keys_keypair_consistent() {
        // The returned ElGamal keypair's public key MUST equal
        // `ElGamalPubkey::new(secret)` so callers can rely on the keypair
        // invariant.
        let ikm = [0x33u8; 64];
        let (kp, _ae) = derive_confidential_keys_from_ikm(&ikm).unwrap();
        assert_eq!(*kp.pubkey(), ElGamalPubkey::new(kp.secret()));
    }

    #[test]
    fn test_external_hkdf_matches_sdk_output() {
        // The documented interop contract: an external implementation
        // (Web Crypto subtle.deriveBits, Apple CryptoKit HKDF<SHA512>, Go
        // x/crypto/hkdf, ...) running HKDF-SHA512 with the published salt
        // and info strings MUST produce the same bytes as the SDK. This
        // test reproduces the spec from scratch and asserts byte-equality
        // with the SDK output. Regression guard for any future drift in
        // the HKDF chain shape (e.g., re-introducing a double-Extract or
        // changing the info strings).
        let ikm = [0x55u8; 64];
        let (sdk_kp, sdk_ae) = derive_confidential_keys_from_ikm(&ikm).unwrap();

        let hkdf = Hkdf::<Sha512>::new(Some(HKDF_SALT), &ikm);

        let mut external_ae = [0u8; AE_KEY_LEN];
        hkdf.expand(AE_HKDF_INFO, &mut external_ae).unwrap();

        let mut external_wide = [0u8; 64];
        hkdf.expand(ELGAMAL_HKDF_INFO, &mut external_wide).unwrap();
        let external_scalar = Scalar::from_bytes_mod_order_wide(&external_wide);

        assert_eq!(<[u8; AE_KEY_LEN]>::from(&sdk_ae), external_ae);
        assert_eq!(sdk_kp.secret().as_bytes(), external_scalar.as_bytes());
    }

    #[test]
    fn test_derive_confidential_keys_from_signature_rejects_default() {
        let sig = Signature::default();
        let err = derive_confidential_keys_from_signature(&sig).unwrap_err();
        assert!(matches!(err, ElGamalError::DefaultSignatureRejected));
    }

    #[test]
    fn test_derive_confidential_keys_rejects_null_signer() {
        use solana_signer::null_signer::NullSigner;
        // `NullSigner` returns the default signature for any message, so
        // the signer-side path must surface a rejection rather than
        // silently producing predictable keys.
        let null_signer = NullSigner::new(&solana_address::Address::default());
        assert!(derive_confidential_keys_with_seed(&null_signer, &[0x11u8; 32]).is_err());
    }
}
