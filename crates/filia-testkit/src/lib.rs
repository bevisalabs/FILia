//! Test support for FILia: deterministic generators for realistic file trees and
//! a brute-force oracle that computes the expected duplicate relations by
//! comparing every file byte by byte.
//!
//! Everything is seeded, so a failing test is reproducible.

pub mod audio;
pub mod content;
pub mod library;
pub mod oracle;
pub mod rng;
pub mod tree;

pub use library::{BulkStats, Library, generate_bulk, generate_library, generate_library_in};
pub use oracle::{Expected, oracle};
pub use rng::Rng;
pub use tree::{Tree, walk};

/// 50 KiB, the default prefix size of the scanner.
pub const PREFIX: usize = 50 * 1024;
pub const KIB: usize = 1024;
pub const MIB: usize = 1024 * 1024;
