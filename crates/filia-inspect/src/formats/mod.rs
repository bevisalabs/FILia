//! Structure walks of photo and video formats. They read headers and metadata
//! only (never pixels or frames), check every length against the file, and stop
//! at fixed limits for counts and nesting.

pub mod bmff;
pub mod gif;
pub mod jpeg;
pub mod png;
pub mod riff;
pub mod tiff;
