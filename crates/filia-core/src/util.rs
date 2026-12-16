use serde::Serializer;
use std::path::Path;

/// Paths may not be valid UTF-8. Reports show them lossily; the core keeps
/// the exact `PathBuf` for any file operation.
pub(crate) fn ser_path<S: Serializer>(p: &Path, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&p.to_string_lossy())
}

pub(crate) fn ser_paths<S: Serializer>(ps: &[std::path::PathBuf], s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeSeq;
    let mut seq = s.serialize_seq(Some(ps.len()))?;
    for p in ps {
        seq.serialize_element(&p.to_string_lossy())?;
    }
    seq.end()
}
