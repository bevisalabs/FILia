//! Structure walks of photo and video formats and PDF. They read headers and
//! metadata, follow the structure through the whole file, check every length
//! against the file, and stop at fixed limits for counts and nesting. The
//! coded image data is checked at bitstream level (JPEG Huffman scans, PNG
//! image data, H.264/HEVC parameter sets) without building pictures.

pub mod bmff;
pub mod gif;
pub mod jpeg;
mod jpeg_scan;
pub mod pdf;
pub mod png;
pub mod riff;
pub mod tiff;
mod video_params;
