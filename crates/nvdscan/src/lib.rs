//! nvdscan: the name-match scan of vulnix 1.12.4, without vulnix.
//!
//! A package (a `.drv` file) is matched against the NVD by product name and
//! version, as vulnix does it: the vendor is ignored, and of the AND/OR
//! logic of a CPE configuration only where it applies is kept (a node about
//! other systems is no hit, `nvd::Place`), so a hit is a lead to check,
//! never proof.
//! CVEs named in the package's patches count as fixed.
//!
//! The crate does no input or output of its own: the caller downloads and
//! unpacks the feeds, finds the derivation files and keeps the reduced copy
//! of the NVD. What the crate reads is checked the way vulnix reads it:
//! where vulnix skips a record, it is skipped here; where vulnix fails,
//! this fails. Each module says where it deliberately differs.

pub mod drv;
pub mod feed;
pub mod json;
pub mod nvd;
pub mod version;

use std::fmt;

/// The input could not be read the way vulnix reads it. The text is this
/// crate's own, never taken from the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
