//! Structure walks of photo and video formats and PDF. They read headers and
//! metadata (never decode pixels or frames), follow the structure through the
//! whole file, check every length against the file, and stop at fixed limits
//! for counts and nesting.

pub mod bmff;
pub mod gif;
pub mod jpeg;
pub mod pdf;
pub mod png;
pub mod riff;
pub mod tiff;
