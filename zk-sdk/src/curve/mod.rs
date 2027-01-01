//! Elliptic curve backend used by the SDK.
//!
//! By default, the SDK uses the Ristretto group over Curve25519 provided by
//! [`solana_ed25519`](https://docs.rs/solana-ed25519). With the `baby_jubjub_backend` feature,
//! the SDK instead uses the prime-order subgroup of the Baby JubJub curve, implemented with
//! arkworks' `ark-ed-on-bn254`. Both backends expose the same module layout (`constants`,
//! `ristretto`, `scalar`, `traits`) so that the rest of the SDK is backend-agnostic.
//!
//! The Baby JubJub backend is experimental: it is not constant time and its encodings, generators,
//! and proofs are incompatible with the default backend.
//!
//! Because the backend *replaces* the default one rather than adding to it, and Cargo unifies
//! features across the whole dependency graph, a single dependency enabling
//! `baby_jubjub_backend` would silently switch every user of this crate in the same build. To
//! prevent that, the feature also requires the top-level build to opt in explicitly with
//! `RUSTFLAGS="--cfg zk_sdk_unstable_baby_jubjub"` (and the same in `RUSTDOCFLAGS` for
//! `cargo doc`), which dependencies cannot set on a downstream crate's behalf.

#[cfg(all(feature = "baby_jubjub_backend", not(zk_sdk_unstable_baby_jubjub)))]
compile_error!(
    "the `baby_jubjub_backend` feature of solana-zk-sdk replaces the default Ristretto backend for \
     every crate in this build. If this is intended, build with \
     RUSTFLAGS=\"--cfg zk_sdk_unstable_baby_jubjub\"; otherwise, find and remove the dependency \
     that enables `baby_jubjub_backend`."
);

#[cfg(feature = "baby_jubjub_backend")]
mod baby_jubjub;

#[cfg(feature = "baby_jubjub_backend")]
pub use baby_jubjub::{constants, ristretto, scalar, traits};
#[cfg(not(feature = "baby_jubjub_backend"))]
pub use solana_ed25519::{constants, ristretto, scalar, traits};

/// Returns the compressed encoding of the identity element for the active backend.
///
/// For the default Ristretto backend this is all zeros, but that is not true in general.
#[cfg(test)]
pub(crate) fn identity_point_bytes() -> [u8; 32] {
    use traits::Identity;
    ristretto::RistrettoPoint::identity().compress().to_bytes()
}

/// Returns a 32-byte string that is never a valid compressed point for the active backend.
///
/// Tests should use this instead of flipping bytes of a valid encoding: whether a perturbed
/// encoding still decodes depends on the backend (under Baby JubJub it often does).
#[cfg(test)]
pub(crate) fn invalid_point_bytes() -> [u8; 32] {
    // Ristretto: a non-canonical ("negative") field element encoding.
    #[cfg(not(feature = "baby_jubjub_backend"))]
    let bytes = {
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        bytes
    };
    // Baby JubJub: `y = 0` decodes to an order-4 point outside the prime-order subgroup.
    #[cfg(feature = "baby_jubjub_backend")]
    let bytes = [0u8; 32];
    debug_assert!(ristretto::CompressedRistretto(bytes).decompress().is_none());
    bytes
}
