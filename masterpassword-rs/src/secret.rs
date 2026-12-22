//! Secret-holding wrappers with redacted `Debug` output.
//!
//! With the (default) `zeroize` feature enabled they additionally wipe their
//! contents on drop. Without the feature the redacting `Debug` output stays,
//! but memory is not wiped.

/// Owns a secret `String`: never prints itself, wiped on drop when the
/// `zeroize` feature is enabled (the default).
#[cfg(feature = "zeroize")]
pub(crate) type SecretString = zeroize::Zeroizing<String>;

/// Owns a fixed-size secret byte array: never prints itself, wiped on drop
/// when the `zeroize` feature is enabled (the default).
#[cfg(feature = "zeroize")]
pub(crate) type SecretBytes<const N: usize> = zeroize::Zeroizing<[u8; N]>;

#[cfg(not(feature = "zeroize"))]
use std::ops::{Deref, DerefMut};

#[cfg(not(feature = "zeroize"))]
pub(crate) struct SecretString(String);

#[cfg(not(feature = "zeroize"))]
impl SecretString {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }
}

#[cfg(not(feature = "zeroize"))]
impl Deref for SecretString {
    type Target = String;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(not(feature = "zeroize"))]
impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(not(feature = "zeroize"))]
pub(crate) struct SecretBytes<const N: usize>([u8; N]);

#[cfg(not(feature = "zeroize"))]
impl<const N: usize> SecretBytes<N> {
    pub(crate) fn new(value: [u8; N]) -> Self {
        Self(value)
    }
}

#[cfg(not(feature = "zeroize"))]
impl<const N: usize> Deref for SecretBytes<N> {
    type Target = [u8; N];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(not(feature = "zeroize"))]
impl<const N: usize> DerefMut for SecretBytes<N> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(not(feature = "zeroize"))]
impl<const N: usize> std::fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}
