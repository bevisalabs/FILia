//! Structure walks of photo and video formats and PDF. They read headers and
//! metadata, follow the structure through the whole file, check every length
//! against the file, and stop at fixed limits for counts and nesting. The
//! coded image data is checked at bitstream level (JPEG Huffman scans, PNG
//! image data, H.264/HEVC parameter sets) without building pictures. Audio
//! (WAV, AIFF, MP3, AAC, FLAC, Ogg) is walked the same way: tags, chunks,
//! frames and pages, and the raw bytes of uncompressed PCM are counted.

pub mod audio;
pub mod bmff;
pub mod flac;
pub mod gif;
pub mod id3;
pub mod jpeg;
mod jpeg_scan;
pub mod mpeg_audio;
pub mod ogg;
pub mod pcm;
pub mod pdf;
pub mod png;
pub mod riff;
pub mod tiff;
mod video_params;
pub mod wav;
