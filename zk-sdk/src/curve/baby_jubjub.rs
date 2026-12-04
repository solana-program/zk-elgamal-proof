//! Experimental Baby JubJub backend.
//!
//! This module mirrors the subset of the `solana_ed25519` API (`constants`, `ristretto`,
//! `scalar`, `traits`) that the SDK relies on, but implements it over the prime-order subgroup
//! of the Baby JubJub twisted Edwards curve using arkworks' `ark-ed-on-bn254` crate.
//!
//! The type names (`RistrettoPoint`, `CompressedRistretto`) are kept so that the rest of the SDK
//! compiles unchanged against either backend. Under this backend they denote elements of the
//! order-`r` subgroup of Baby JubJub, where
//! `r = 2736030358979909402780800718157159386076813972158567259200215660948447373041`.
//!
//! # Encodings
//!
//! - Scalars are encoded as 32-byte little-endian integers. Canonical encodings must be `< r`.
//! - Points are encoded with the arkworks compressed twisted Edwards encoding: the little-endian
//!   `y` coordinate with the sign of `x` stored in the most significant bit. Decompression rejects
//!   points that are not on the curve, not in the prime-order subgroup, or not canonically encoded.
//!
//! # Security caveats
//!
//! This backend is a prototype. Unlike `solana_ed25519`, arkworks does not provide constant-time
//! scalar multiplication or field inversion, so operations on secret scalars may leak timing
//! information. The hash-to-curve map is a try-and-increment construction that is only suitable
//! for deriving public generators.

use {
    ark_ec::{
        twisted_edwards::{Affine, Projective},
        AdditiveGroup, AffineRepr, CurveGroup, PrimeGroup, VariableBaseMSM,
    },
    ark_ed_on_bn254::{EdwardsAffine, EdwardsConfig, EdwardsProjective, Fq, Fr},
    ark_ff::{BigInt, Field, MontFp, PrimeField, Zero},
    ark_serialize::{CanonicalDeserialize, CanonicalSerialize},
    core::{
        array::TryFromSliceError,
        borrow::Borrow,
        fmt,
        iter::{Product, Sum},
        ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
    },
    sha3::{
        digest::{typenum::U64, Digest},
        Sha3_512,
    },
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
    zeroize::Zeroize,
};

const ENCODING_LEN: usize = 32;

/// Serde helpers that encode a fixed 32-byte array as a tuple, matching `solana_ed25519`.
mod serde_bytes32 {
    use {
        super::ENCODING_LEN,
        core::fmt,
        serde::{
            de::{Error, SeqAccess, Visitor},
            ser::SerializeTuple,
            Deserializer, Serializer,
        },
    };

    pub(super) fn serialize<S: Serializer>(
        bytes: &[u8; ENCODING_LEN],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut tup = serializer.serialize_tuple(ENCODING_LEN)?;
        for byte in bytes {
            tup.serialize_element(byte)?;
        }
        tup.end()
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; ENCODING_LEN], D::Error> {
        struct BytesVisitor;

        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = [u8; ENCODING_LEN];

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("32 bytes")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = [0u8; ENCODING_LEN];
                for (i, byte) in bytes.iter_mut().enumerate() {
                    *byte = seq
                        .next_element()?
                        .ok_or_else(|| Error::invalid_length(i, &"expected 32 bytes"))?;
                }
                Ok(bytes)
            }
        }

        deserializer.deserialize_tuple(ENCODING_LEN, BytesVisitor)
    }
}

pub mod scalar {
    //! Scalars modulo the order of the Baby JubJub prime-order subgroup.

    use super::*;

    /// An element of the scalar field of the Baby JubJub prime-order subgroup.
    ///
    /// Like `solana_ed25519::scalar::Scalar`, the value is stored as its canonical 32-byte
    /// little-endian encoding so that [`Scalar::as_bytes`] can return a reference.
    #[derive(Copy, Clone, Default, PartialEq, Eq, Hash)]
    pub struct Scalar {
        bytes: [u8; 32],
    }

    impl fmt::Debug for Scalar {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "Scalar{{ bytes: {:?} }}", self.bytes)
        }
    }

    impl Scalar {
        /// The scalar `0`.
        pub const ZERO: Self = Self { bytes: [0u8; 32] };

        /// The scalar `1`.
        pub const ONE: Self = {
            let mut bytes = [0u8; 32];
            bytes[0] = 1;
            Self { bytes }
        };

        pub(crate) fn from_fr(fr: Fr) -> Self {
            let limbs = fr.into_bigint().0;
            let mut bytes = [0u8; 32];
            for (chunk, limb) in bytes.chunks_exact_mut(8).zip(limbs.iter()) {
                chunk.copy_from_slice(&limb.to_le_bytes());
            }
            Self { bytes }
        }

        /// The little-endian 64-bit limbs of the canonical integer representative.
        pub(crate) fn limbs_le(&self) -> [u64; 4] {
            self.limbs()
        }

        pub(crate) fn to_fr(self) -> Fr {
            Fr::from_bigint(BigInt(self.limbs())).expect("scalar bytes are canonical")
        }

        fn limbs(&self) -> [u64; 4] {
            let mut limbs = [0u64; 4];
            for (limb, chunk) in limbs.iter_mut().zip(self.bytes.chunks_exact(8)) {
                *limb = u64::from_le_bytes(chunk.try_into().unwrap());
            }
            limbs
        }

        /// Reduces a 32-byte little-endian integer modulo `r`.
        pub fn from_bytes_mod_order(bytes: [u8; 32]) -> Self {
            Self::from_fr(Fr::from_le_bytes_mod_order(&bytes))
        }

        /// Reduces a 64-byte little-endian integer modulo `r`.
        pub fn from_bytes_mod_order_wide(bytes: &[u8; 64]) -> Self {
            Self::from_fr(Fr::from_le_bytes_mod_order(bytes))
        }

        /// Parses a canonical (`< r`) 32-byte little-endian encoding.
        pub fn from_canonical_bytes(bytes: [u8; 32]) -> CtOption<Self> {
            let candidate = Self { bytes };
            let is_canonical = Fr::from_bigint(BigInt(candidate.limbs())).is_some();
            CtOption::new(candidate, Choice::from(is_canonical as u8))
        }

        /// Hashes `input` with a 64-byte digest and reduces the output modulo `r`.
        pub fn hash_from_bytes<D>(input: &[u8]) -> Self
        where
            D: Digest<OutputSize = U64> + Default,
        {
            let mut hash = D::default();
            hash.update(input);
            Self::from_hash(hash)
        }

        /// Reduces the output of a 64-byte digest modulo `r`.
        pub fn from_hash<D>(hash: D) -> Self
        where
            D: Digest<OutputSize = U64>,
        {
            let mut output = [0u8; 64];
            output.copy_from_slice(hash.finalize().as_slice());
            let scalar = Self::from_bytes_mod_order_wide(&output);
            output.zeroize();
            scalar
        }

        /// Returns the canonical 32-byte little-endian encoding.
        pub const fn to_bytes(&self) -> [u8; 32] {
            self.bytes
        }

        /// Views the canonical 32-byte little-endian encoding.
        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.bytes
        }

        /// Returns the multiplicative inverse, or zero if `self` is zero.
        ///
        /// NOTE: unlike `solana_ed25519`, this is not constant time.
        pub fn invert(&self) -> Self {
            Self::from_fr(self.to_fr().inverse().unwrap_or(Fr::ZERO))
        }

        /// Inverts every element of `inputs` in place and returns the inverse of their product.
        pub fn invert_batch_alloc(inputs: &mut [Scalar]) -> Scalar {
            let mut fields: Vec<Fr> = inputs.iter().map(|s| s.to_fr()).collect();
            let product: Fr = fields.iter().product();
            ark_ff::batch_inversion(&mut fields);
            for (input, inverted) in inputs.iter_mut().zip(fields) {
                *input = Self::from_fr(inverted);
            }
            Self::from_fr(product.inverse().unwrap_or(Fr::ZERO))
        }
    }

    impl ConstantTimeEq for Scalar {
        fn ct_eq(&self, other: &Self) -> Choice {
            self.bytes.ct_eq(&other.bytes)
        }
    }

    impl ConditionallySelectable for Scalar {
        fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
            let mut bytes = [0u8; 32];
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = u8::conditional_select(&a.bytes[i], &b.bytes[i], choice);
            }
            Self { bytes }
        }
    }

    impl Zeroize for Scalar {
        fn zeroize(&mut self) {
            self.bytes.zeroize();
        }
    }

    macro_rules! impl_from_uint {
        ($($t:ty),*) => {$(
            impl From<$t> for Scalar {
                fn from(x: $t) -> Self {
                    Self::from_fr(Fr::from(x))
                }
            }
        )*};
    }
    impl_from_uint!(u8, u16, u32, u64, u128);

    macro_rules! impl_scalar_binop {
        ($trait:ident, $method:ident, $assign_trait:ident, $assign_method:ident, $op:tt) => {
            impl<'a> $trait<&'a Scalar> for &Scalar {
                type Output = Scalar;
                fn $method(self, rhs: &'a Scalar) -> Scalar {
                    Scalar::from_fr(self.to_fr() $op rhs.to_fr())
                }
            }
            impl<'a> $trait<&'a Scalar> for Scalar {
                type Output = Scalar;
                fn $method(self, rhs: &'a Scalar) -> Scalar {
                    &self $op rhs
                }
            }
            impl $trait<Scalar> for &Scalar {
                type Output = Scalar;
                fn $method(self, rhs: Scalar) -> Scalar {
                    self $op &rhs
                }
            }
            impl $trait<Scalar> for Scalar {
                type Output = Scalar;
                fn $method(self, rhs: Scalar) -> Scalar {
                    &self $op &rhs
                }
            }
            impl<'a> $assign_trait<&'a Scalar> for Scalar {
                fn $assign_method(&mut self, rhs: &'a Scalar) {
                    *self = &*self $op rhs;
                }
            }
            impl $assign_trait<Scalar> for Scalar {
                fn $assign_method(&mut self, rhs: Scalar) {
                    *self = &*self $op &rhs;
                }
            }
        };
    }
    impl_scalar_binop!(Add, add, AddAssign, add_assign, +);
    impl_scalar_binop!(Sub, sub, SubAssign, sub_assign, -);
    impl_scalar_binop!(Mul, mul, MulAssign, mul_assign, *);

    impl Neg for &Scalar {
        type Output = Scalar;
        fn neg(self) -> Scalar {
            Scalar::from_fr(-self.to_fr())
        }
    }

    impl Neg for Scalar {
        type Output = Scalar;
        fn neg(self) -> Scalar {
            -&self
        }
    }

    impl<T: Borrow<Scalar>> Sum<T> for Scalar {
        fn sum<I: Iterator<Item = T>>(iter: I) -> Self {
            iter.fold(Scalar::ZERO, |acc, s| acc + s.borrow())
        }
    }

    impl<T: Borrow<Scalar>> Product<T> for Scalar {
        fn product<I: Iterator<Item = T>>(iter: I) -> Self {
            iter.fold(Scalar::ONE, |acc, s| acc * s.borrow())
        }
    }

    impl serde::Serialize for Scalar {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::serde_bytes32::serialize(&self.to_bytes(), serializer)
        }
    }

    impl<'de> serde::Deserialize<'de> for Scalar {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let bytes = super::serde_bytes32::deserialize(deserializer)?;
            Option::from(Scalar::from_canonical_bytes(bytes))
                .ok_or_else(|| serde::de::Error::custom("scalar was not canonically encoded"))
        }
    }
}

pub mod ristretto {
    //! Elements of the Baby JubJub prime-order subgroup.
    //!
    //! The `Ristretto` names are kept for source compatibility with the default backend.

    use super::{scalar::Scalar, traits::*, *};

    /// An element of the prime-order subgroup of Baby JubJub, in extended projective coordinates.
    #[derive(Copy, Clone, Default, PartialEq, Eq)]
    pub struct RistrettoPoint(pub(crate) EdwardsProjective);

    /// A 32-byte compressed encoding of a [`RistrettoPoint`].
    #[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct CompressedRistretto(pub [u8; 32]);

    impl fmt::Debug for RistrettoPoint {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "RistrettoPoint{{ {:?} }}", self.compress())
        }
    }

    impl fmt::Debug for CompressedRistretto {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "CompressedRistretto: {:?}", self.as_bytes())
        }
    }

    impl Default for CompressedRistretto {
        /// The encoding of the identity element.
        fn default() -> Self {
            Self::identity()
        }
    }

    fn compress_affine(point: &EdwardsAffine) -> CompressedRistretto {
        let mut bytes = [0u8; 32];
        point
            .serialize_compressed(&mut bytes[..])
            .expect("a compressed Baby JubJub point is 32 bytes");
        CompressedRistretto(bytes)
    }

    impl CompressedRistretto {
        /// Copies the bytes of this encoding.
        pub const fn to_bytes(&self) -> [u8; 32] {
            self.0
        }

        /// Views this encoding as a byte array.
        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.0
        }

        /// Constructs an encoding from a 32-byte slice.
        pub fn from_slice(bytes: &[u8]) -> Result<Self, TryFromSliceError> {
            bytes.try_into().map(Self)
        }

        /// Decompresses the encoding.
        ///
        /// Returns `None` unless the bytes are the canonical encoding of a point in the
        /// prime-order subgroup.
        pub fn decompress(&self) -> Option<RistrettoPoint> {
            // `deserialize_compressed` checks that the point lies on the curve and in the
            // prime-order subgroup.
            let affine = EdwardsAffine::deserialize_compressed(&self.0[..]).ok()?;
            // Reject non-canonical encodings (e.g. a set unused high bit or a negative zero `x`).
            if compress_affine(&affine) != *self {
                return None;
            }
            Some(RistrettoPoint(affine.into_group()))
        }
    }

    impl Identity for CompressedRistretto {
        fn identity() -> Self {
            let mut bytes = [0u8; 32];
            bytes[0] = 1; // y = 1, sign(x) = 0
            Self(bytes)
        }
    }

    impl IsIdentity for CompressedRistretto {
        fn is_identity(&self) -> bool {
            self.0.ct_eq(&Self::identity().0).into()
        }
    }

    impl TryFrom<&[u8]> for CompressedRistretto {
        type Error = TryFromSliceError;
        fn try_from(slice: &[u8]) -> Result<Self, TryFromSliceError> {
            Self::from_slice(slice)
        }
    }

    impl Zeroize for CompressedRistretto {
        /// Wipes the underlying memory, then resets to the identity so a zeroized
        /// value stays valid (matching `Default` and the default Ristretto backend).
        fn zeroize(&mut self) {
            self.0.zeroize();
            *self = Self::identity();
        }
    }

    impl RistrettoPoint {
        /// Compresses this point to its canonical 32-byte encoding.
        pub fn compress(&self) -> CompressedRistretto {
            compress_affine(&self.0.into_affine())
        }

        /// Computes `compress(2 * P)` for each input point, sharing a single field inversion.
        pub fn double_and_compress_batch<'a, I>(points: I) -> Vec<CompressedRistretto>
        where
            I: IntoIterator<Item = &'a RistrettoPoint>,
        {
            let doubled: Vec<EdwardsProjective> =
                points.into_iter().map(|p| p.0.double()).collect();
            EdwardsProjective::normalize_batch(&doubled)
                .iter()
                .map(compress_affine)
                .collect()
        }

        /// Maps 64 uniformly random bytes to a point in the prime-order subgroup.
        ///
        /// This uses try-and-increment followed by cofactor clearing. It is NOT constant time
        /// and must only be used on public inputs (e.g. to derive generators).
        pub fn from_uniform_bytes(bytes: &[u8; 64]) -> RistrettoPoint {
            const DOMAIN: &[u8] = b"solana-zk-sdk-baby-jubjub-from-uniform-bytes";
            for counter in 0u32.. {
                let digest = Sha3_512::new()
                    .chain_update(DOMAIN)
                    .chain_update(bytes)
                    .chain_update(counter.to_le_bytes())
                    .finalize();
                let y = Fq::from_le_bytes_mod_order(&digest[..32]);
                let greatest = digest[32] & 1 == 1;
                let Some(point) = Affine::<EdwardsConfig>::get_point_from_y_unchecked(y, greatest)
                else {
                    continue;
                };
                let point = point.mul_by_cofactor_to_group();
                if !point.is_zero() {
                    return RistrettoPoint(point);
                }
            }
            unreachable!("try-and-increment terminates with overwhelming probability")
        }

        /// Hashes `input` with a 64-byte digest and maps the output to a point.
        ///
        /// See [`RistrettoPoint::from_uniform_bytes`] for caveats.
        pub fn hash_from_bytes<D>(input: &[u8]) -> RistrettoPoint
        where
            D: Digest<OutputSize = U64> + Default,
        {
            let mut hash = D::default();
            hash.update(input);
            let mut output = [0u8; 64];
            output.copy_from_slice(hash.finalize().as_slice());
            Self::from_uniform_bytes(&output)
        }
    }

    impl Identity for RistrettoPoint {
        fn identity() -> Self {
            Self(EdwardsProjective::zero())
        }
    }

    impl IsIdentity for RistrettoPoint {
        fn is_identity(&self) -> bool {
            self.0.is_zero()
        }
    }

    impl Zeroize for RistrettoPoint {
        /// Wipes the underlying memory, then resets to the identity so a zeroized
        /// value stays valid (matching `Default` and the default Ristretto backend).
        fn zeroize(&mut self) {
            self.0.zeroize();
            *self = Self::identity();
        }
    }

    fn select_fq(a: &Fq, b: &Fq, choice: Choice) -> Fq {
        let (a, b) = ((a.0).0, (b.0).0);
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            *limb = u64::conditional_select(&a[i], &b[i], choice);
        }
        Fq::new_unchecked(BigInt(limbs))
    }

    impl ConditionallySelectable for RistrettoPoint {
        fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
            // Both inputs hold reduced Montgomery-form coordinates, so selecting limbs yields
            // valid coordinates.
            RistrettoPoint(EdwardsProjective::new_unchecked(
                select_fq(&a.0.x, &b.0.x, choice),
                select_fq(&a.0.y, &b.0.y, choice),
                select_fq(&a.0.t, &b.0.t, choice),
                select_fq(&a.0.z, &b.0.z, choice),
            ))
        }
    }

    impl ConstantTimeEq for RistrettoPoint {
        fn ct_eq(&self, other: &Self) -> Choice {
            self.compress().0.ct_eq(&other.compress().0)
        }
    }

    macro_rules! impl_point_binop {
        ($trait:ident, $method:ident, $assign_trait:ident, $assign_method:ident, $op:tt) => {
            impl<'a> $trait<&'a RistrettoPoint> for &RistrettoPoint {
                type Output = RistrettoPoint;
                fn $method(self, rhs: &'a RistrettoPoint) -> RistrettoPoint {
                    RistrettoPoint(self.0 $op rhs.0)
                }
            }
            impl<'a> $trait<&'a RistrettoPoint> for RistrettoPoint {
                type Output = RistrettoPoint;
                fn $method(self, rhs: &'a RistrettoPoint) -> RistrettoPoint {
                    &self $op rhs
                }
            }
            impl $trait<RistrettoPoint> for &RistrettoPoint {
                type Output = RistrettoPoint;
                fn $method(self, rhs: RistrettoPoint) -> RistrettoPoint {
                    self $op &rhs
                }
            }
            impl $trait<RistrettoPoint> for RistrettoPoint {
                type Output = RistrettoPoint;
                fn $method(self, rhs: RistrettoPoint) -> RistrettoPoint {
                    &self $op &rhs
                }
            }
            impl<'a> $assign_trait<&'a RistrettoPoint> for RistrettoPoint {
                fn $assign_method(&mut self, rhs: &'a RistrettoPoint) {
                    *self = &*self $op rhs;
                }
            }
            impl $assign_trait<RistrettoPoint> for RistrettoPoint {
                fn $assign_method(&mut self, rhs: RistrettoPoint) {
                    *self = &*self $op &rhs;
                }
            }
        };
    }
    impl_point_binop!(Add, add, AddAssign, add_assign, +);
    impl_point_binop!(Sub, sub, SubAssign, sub_assign, -);

    impl Neg for &RistrettoPoint {
        type Output = RistrettoPoint;
        fn neg(self) -> RistrettoPoint {
            RistrettoPoint(-self.0)
        }
    }

    impl Neg for RistrettoPoint {
        type Output = RistrettoPoint;
        fn neg(self) -> RistrettoPoint {
            -&self
        }
    }

    impl<'a> Mul<&'a Scalar> for &RistrettoPoint {
        type Output = RistrettoPoint;
        /// NOTE: arkworks scalar multiplication is not constant time.
        fn mul(self, scalar: &'a Scalar) -> RistrettoPoint {
            RistrettoPoint(self.0.mul_bigint(scalar.limbs_le()))
        }
    }

    impl<'a> Mul<&'a RistrettoPoint> for &Scalar {
        type Output = RistrettoPoint;
        fn mul(self, point: &'a RistrettoPoint) -> RistrettoPoint {
            point * self
        }
    }

    macro_rules! impl_mul_variants {
        ($lhs:ty, $rhs:ty) => {
            impl<'a> Mul<&'a $rhs> for $lhs {
                type Output = RistrettoPoint;
                fn mul(self, rhs: &'a $rhs) -> RistrettoPoint {
                    &self * rhs
                }
            }
            impl Mul<$rhs> for &$lhs {
                type Output = RistrettoPoint;
                fn mul(self, rhs: $rhs) -> RistrettoPoint {
                    self * &rhs
                }
            }
            impl Mul<$rhs> for $lhs {
                type Output = RistrettoPoint;
                fn mul(self, rhs: $rhs) -> RistrettoPoint {
                    &self * &rhs
                }
            }
        };
    }
    impl_mul_variants!(RistrettoPoint, Scalar);
    impl_mul_variants!(Scalar, RistrettoPoint);

    impl<'a> MulAssign<&'a Scalar> for RistrettoPoint {
        fn mul_assign(&mut self, scalar: &'a Scalar) {
            *self = &*self * scalar;
        }
    }

    impl MulAssign<Scalar> for RistrettoPoint {
        fn mul_assign(&mut self, scalar: Scalar) {
            *self = &*self * &scalar;
        }
    }

    impl<T: Borrow<RistrettoPoint>> Sum<T> for RistrettoPoint {
        fn sum<I: Iterator<Item = T>>(iter: I) -> Self {
            iter.fold(RistrettoPoint::identity(), |acc, p| acc + p.borrow())
        }
    }

    fn msm(scalars: Vec<Fr>, points: Vec<EdwardsProjective>) -> RistrettoPoint {
        assert_eq!(
            scalars.len(),
            points.len(),
            "multiscalar multiplication requires equal-length inputs"
        );
        let bases = EdwardsProjective::normalize_batch(&points);
        RistrettoPoint(EdwardsProjective::msm_unchecked(&bases, &scalars))
    }

    impl MultiscalarMul for RistrettoPoint {
        type Point = RistrettoPoint;

        /// NOTE: unlike `solana_ed25519`, this is not constant time.
        fn multiscalar_mul<I, J>(scalars: I, points: J) -> RistrettoPoint
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator,
            J::Item: Borrow<RistrettoPoint>,
        {
            msm(
                scalars.into_iter().map(|s| s.borrow().to_fr()).collect(),
                points.into_iter().map(|p| p.borrow().0).collect(),
            )
        }
    }

    impl VartimeMultiscalarMul for RistrettoPoint {
        type Point = RistrettoPoint;

        fn optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<RistrettoPoint>
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator<Item = Option<RistrettoPoint>>,
        {
            let points = points
                .into_iter()
                .map(|p| p.map(|p| p.0))
                .collect::<Option<Vec<_>>>()?;
            Some(msm(
                scalars.into_iter().map(|s| s.borrow().to_fr()).collect(),
                points,
            ))
        }
    }

    impl serde::Serialize for RistrettoPoint {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::serde_bytes32::serialize(&self.compress().0, serializer)
        }
    }

    impl<'de> serde::Deserialize<'de> for RistrettoPoint {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let bytes = super::serde_bytes32::deserialize(deserializer)?;
            CompressedRistretto(bytes)
                .decompress()
                .ok_or_else(|| serde::de::Error::custom("decompression failed"))
        }
    }

    impl serde::Serialize for CompressedRistretto {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::serde_bytes32::serialize(&self.0, serializer)
        }
    }

    impl<'de> serde::Deserialize<'de> for CompressedRistretto {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::serde_bytes32::deserialize(deserializer).map(CompressedRistretto)
        }
    }
}

pub mod traits {
    //! Group traits mirroring `solana_ed25519::traits`.

    use {super::scalar::Scalar, core::borrow::Borrow};

    /// Types with an identity element.
    pub trait Identity {
        fn identity() -> Self;
    }

    /// Types that can be tested for being the identity element.
    pub trait IsIdentity {
        fn is_identity(&self) -> bool;
    }

    /// Multiscalar multiplication.
    pub trait MultiscalarMul {
        type Point;

        fn multiscalar_mul<I, J>(scalars: I, points: J) -> Self::Point
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator,
            J::Item: Borrow<Self::Point>;
    }

    /// Variable-time multiscalar multiplication.
    pub trait VartimeMultiscalarMul {
        type Point: Clone;

        fn optional_multiscalar_mul<I, J>(scalars: I, points: J) -> Option<Self::Point>
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator<Item = Option<Self::Point>>;

        fn vartime_multiscalar_mul<I, J>(scalars: I, points: J) -> Self::Point
        where
            I: IntoIterator,
            I::Item: Borrow<Scalar>,
            J: IntoIterator,
            J::Item: Borrow<Self::Point>,
        {
            Self::optional_multiscalar_mul(
                scalars,
                points.into_iter().map(|p| Some(p.borrow().clone())),
            )
            .expect("all points are present")
        }
    }
}

pub mod constants {
    //! Baby JubJub group constants.

    use super::{
        ristretto::{CompressedRistretto, RistrettoPoint},
        *,
    };

    /// `x * y` for the arkworks Baby JubJub generator, i.e. the extended `T` coordinate.
    const BASEPOINT_T: Fq =
        MontFp!("4424572624258259400190220895740628623646141937092755649234300352720297132838");

    /// The arkworks Baby JubJub generator of the prime-order subgroup.
    pub const RISTRETTO_BASEPOINT_POINT: RistrettoPoint =
        RistrettoPoint(Projective::<EdwardsConfig>::new_unchecked(
            ark_ed_on_bn254::GENERATOR_X,
            ark_ed_on_bn254::GENERATOR_Y,
            BASEPOINT_T,
            Fq::ONE,
        ));

    /// The compressed encoding of [`RISTRETTO_BASEPOINT_POINT`].
    pub const RISTRETTO_BASEPOINT_COMPRESSED: CompressedRistretto = CompressedRistretto([
        31, 134, 26, 103, 44, 252, 118, 194, 106, 225, 192, 219, 21, 17, 124, 42, 118, 123, 39, 16,
        31, 237, 172, 144, 158, 32, 88, 167, 36, 108, 170, 170,
    ]);
}

#[cfg(test)]
mod tests {
    use {
        super::{constants::*, ristretto::*, scalar::Scalar, traits::*, *},
        crate::random::random_scalar,
        ark_ec::twisted_edwards::TECurveConfig,
    };

    #[test]
    fn test_basepoint_constants() {
        let generator = EdwardsConfig::GENERATOR;
        assert_eq!(RISTRETTO_BASEPOINT_POINT.0.into_affine(), generator);
        assert_eq!(
            RISTRETTO_BASEPOINT_POINT.compress(),
            RISTRETTO_BASEPOINT_COMPRESSED
        );
        assert!(generator.is_on_curve());
        assert!(generator.is_in_correct_subgroup_assuming_on_curve());
        assert!(generator.mul_bigint(Fr::MODULUS).is_zero());
    }

    #[test]
    fn test_scalar_encoding_roundtrip() {
        for _ in 0..16 {
            let s = random_scalar();
            let decoded = Scalar::from_canonical_bytes(s.to_bytes()).unwrap();
            assert_eq!(s, decoded);
            assert_eq!(Scalar::from_bytes_mod_order(s.to_bytes()), s);
        }
        // r itself is not canonical
        let mut r_bytes = [0u8; 32];
        for (chunk, limb) in r_bytes.chunks_exact_mut(8).zip(Fr::MODULUS.0.iter()) {
            chunk.copy_from_slice(&limb.to_le_bytes());
        }
        assert!(bool::from(Scalar::from_canonical_bytes(r_bytes).is_none()));
        assert!(bool::from(
            Scalar::from_canonical_bytes([0xff; 32]).is_none()
        ));
    }

    #[test]
    fn test_scalar_ct_ops() {
        let a = random_scalar();
        let b = random_scalar();
        assert_eq!(Scalar::conditional_select(&a, &b, Choice::from(0)), a);
        assert_eq!(Scalar::conditional_select(&a, &b, Choice::from(1)), b);
        assert!(bool::from(a.ct_eq(&a)));
        assert!(!bool::from(a.ct_eq(&b)));
        assert_eq!(a * a.invert(), Scalar::ONE);

        let mut batch = vec![a, b];
        let inv_product = Scalar::invert_batch_alloc(&mut batch);
        assert_eq!(batch, vec![a.invert(), b.invert()]);
        assert_eq!(inv_product, (a * b).invert());
    }

    #[test]
    fn test_point_compression() {
        let p = random_scalar() * RISTRETTO_BASEPOINT_POINT;
        assert_eq!(p.compress().decompress().unwrap(), p);

        let identity = RistrettoPoint::identity();
        assert_eq!(identity.compress(), CompressedRistretto::identity());
        assert!(identity.compress().is_identity());
        assert_eq!(identity.compress().decompress().unwrap(), identity);

        // all-zero bytes encode the order-4 point (x = ±1, y = 0), which is rejected
        assert!(CompressedRistretto([0u8; 32]).decompress().is_none());

        // the order-2 point (0, -1) is rejected
        let mut minus_one = [0u8; 32];
        (-Fq::ONE).serialize_compressed(&mut minus_one[..]).unwrap();
        assert!(CompressedRistretto(minus_one).decompress().is_none());

        // a "negative zero" x for the identity is non-canonical
        let mut neg_identity = CompressedRistretto::identity().0;
        neg_identity[31] |= 0x80;
        assert!(CompressedRistretto(neg_identity).decompress().is_none());

        // setting the unused bit is non-canonical
        let mut bytes = p.compress().0;
        bytes[31] ^= 0x40;
        assert!(CompressedRistretto(bytes).decompress().is_none());
    }

    #[test]
    fn test_zeroize_resets_to_identity() {
        let mut p = random_scalar() * RISTRETTO_BASEPOINT_POINT;
        let mut c = p.compress();
        p.zeroize();
        c.zeroize();
        assert!(p.is_identity());
        assert_eq!(p, RistrettoPoint::default());
        assert_ne!(p, RISTRETTO_BASEPOINT_POINT);
        assert!(c.is_identity());
        assert_eq!(c, CompressedRistretto::default());
        assert_eq!(c.decompress(), Some(RistrettoPoint::identity()));
    }

    #[test]
    fn test_double_and_compress_batch() {
        let points: Vec<_> = (0..5)
            .map(|_| random_scalar() * RISTRETTO_BASEPOINT_POINT)
            .collect();
        let expected: Vec<_> = points.iter().map(|p| (p + p).compress()).collect();
        assert_eq!(RistrettoPoint::double_and_compress_batch(&points), expected);
    }

    #[test]
    fn test_hash_to_point_in_subgroup() {
        let p = RistrettoPoint::hash_from_bytes::<Sha3_512>(b"test");
        assert!(!p.is_identity());
        assert!(p.0.into_affine().is_in_correct_subgroup_assuming_on_curve());
        assert_eq!(p, RistrettoPoint::hash_from_bytes::<Sha3_512>(b"test"));
        assert_ne!(p, RistrettoPoint::hash_from_bytes::<Sha3_512>(b"tesu"));
    }

    #[test]
    fn test_multiscalar_mul() {
        let scalars: Vec<_> = (0..8).map(|_| random_scalar()).collect();
        let points: Vec<_> = (0..8)
            .map(|_| random_scalar() * RISTRETTO_BASEPOINT_POINT)
            .collect();
        let expected: RistrettoPoint = scalars.iter().zip(&points).map(|(s, p)| s * p).sum();
        assert_eq!(RistrettoPoint::multiscalar_mul(&scalars, &points), expected);
        assert_eq!(
            RistrettoPoint::vartime_multiscalar_mul(&scalars, &points),
            expected
        );
        assert!(RistrettoPoint::optional_multiscalar_mul(
            &scalars,
            points.iter().map(|_| None::<RistrettoPoint>)
        )
        .is_none());
    }

    #[test]
    fn test_serde_roundtrip() {
        let s = random_scalar();
        let p = s * RISTRETTO_BASEPOINT_POINT;
        let encoded = bincode::serialize(&(s, p, p.compress())).unwrap();
        assert_eq!(encoded.len(), 96);
        let decoded: (Scalar, RistrettoPoint, CompressedRistretto) =
            bincode::deserialize(&encoded).unwrap();
        assert_eq!(decoded, (s, p, p.compress()));
    }
}
