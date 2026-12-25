//! Optional external scanner adapters for SCOPE (PRD section 12 / P4-04).
//!
//! All adapters are opt-in and disabled by default so offline core scans never invoke
//! external binaries or access the network unless explicitly enabled by the user.

#![forbid(unsafe_code)]

pub mod osv;
pub mod scout;
