//! nomos-verifier — clean-room Rust implementation of the NOMOS Act
//! verifier (NOMOS-SPEC-008), built from the specification texts and
//! the published vector files alone. The reference implementations in
//! the specification repository are never read as code; the contract
//! is the spec text plus each vector file's own `_readme`.
//!
//! Build order (per the plan in the lane record): JCS first, then the
//! SPEC-010 signature suites against the suite vectors, then chain
//! resolution, revocation, and the Act verifier itself.

pub mod act;
pub mod chain;
pub mod jcs;
pub mod keys;
pub mod revocation;
pub mod suites;
