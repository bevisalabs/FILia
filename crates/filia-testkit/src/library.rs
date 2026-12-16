//! A generated "home directory" with the kinds of duplicates people really have:
//! copied photo folders, partial backups, interrupted downloads, re-downloaded
//! installers, older versions of growing files and PDFs sharing an embedded font.

use crate::content;
use crate::rng::Rng;
use crate::tree::Tree;
use crate::{KIB, PREFIX};
use std::path::PathBuf;

/// What the folder analysis is expected to say about two folders.
#[derive(Debug, Clone)]
pub struct FolderExpectation {
    /// Folder that should be suggested for keeping (relative to the root).
    pub keep: PathBuf,
    /// The other folder of the pair.
    pub other: PathBuf,
    /// `identical`, `contains` (keep contains other) or `overlap`.
    pub relation: &'static str,
    pub why: &'static str,
}

pub struct Library {
    pub tree: Tree,
    pub folders: Vec<FolderExpectation>,
}

fn expect(keep: &str, other: &str, relation: &'static str, why: &'static str) -> FolderExpectation {
    FolderExpectation {
        keep: keep.into(),
        other: other.into(),
        relation,
        why,
    }
}

/// Generates the library. `scale` (≥1) multiplies the number of files.
pub fn generate_library(seed: u64, scale: usize) -> Library {
    generate_library_in(Tree::new(), seed, scale)
}

/// Like [`generate_library`], in a given tree (e.g. [`Tree::persistent`]).
pub fn generate_library_in(t: Tree, seed: u64, scale: usize) -> Library {
    let scale = scale.max(1);
    let mut rng = Rng::new(seed);
    let mut folders = Vec::new();

    // --- Photos: an exact folder copy and a partial backup ---------------------
    let summer = "Pictures/2023/Summer";
    let n = rng.range(10, 16) * scale;
    let mut photos = Vec::new();
    for i in 0..n {
        let name = format!("IMG_{:04}.jpg", 1000 + i);
        let size = rng.range(60 * KIB, 400 * KIB);
        t.write(
            format!("{summer}/{name}"),
            &content::jpeg(&mut rng.fork(), size),
        );
        photos.push(name);
    }
    t.copy_dir(summer, "Pictures/2023/Summer - Copy");
    folders.push(expect(
        summer,
        "Pictures/2023/Summer - Copy",
        "identical",
        "copy naming",
    ));
    for name in photos.iter().take(n * 6 / 10) {
        t.copy(
            format!("{summer}/{name}"),
            format!("Backup/Pictures/Summer/{name}"),
        );
    }
    folders.push(expect(
        summer,
        "Backup/Pictures/Summer",
        "contains",
        "backup is a subset",
    ));

    // unrelated unique photos, one hardlinked into Favorites
    for i in 0..rng.range(5, 9) * scale {
        let size = rng.range(40 * KIB, 300 * KIB);
        t.write(
            format!("Pictures/2024/Winter/IMG_{:04}.jpg", 2000 + i),
            &content::jpeg(&mut rng.fork(), size),
        );
    }
    t.hardlink(
        "Pictures/2024/Winter/IMG_2000.jpg",
        "Pictures/Favorites/best-of-winter.jpg",
    );

    // --- Documents: contracts with a shared embedded font (≥ prefix) ------------
    let font = content::binary(&mut rng.fork(), PREFIX + 10 * KIB);
    for i in 0..rng.range(3, 6) {
        let size = rng.range(PREFIX + 40 * KIB, 400 * KIB);
        t.write(
            format!("Documents/Contracts/contract-{i}.pdf"),
            &content::pdf(&mut rng.fork(), size, Some(&font)),
        );
    }
    // a PDF without that font
    t.write(
        "Documents/Contracts/terms.pdf",
        &content::pdf(&mut rng.fork(), 120 * KIB, None),
    );

    // --- Finance: a backup with an older (shorter) statement ------------------------
    let stmt = content::csv(&mut rng.fork(), 2500 + rng.range(0, 500)); // ~ 100 KiB
    t.write("Documents/Finance/bank-2026.csv", &stmt);
    t.write(
        "Documents/Finance/bank-2025.csv",
        &content::csv(&mut rng.fork(), 2400),
    );
    t.write(
        "Documents/Finance/notes.txt",
        &content::text(&mut rng.fork(), 3 * KIB),
    );
    t.write(
        "Documents/Finance/tax-2025.pdf",
        &content::pdf(&mut rng.fork(), 90 * KIB, None),
    );
    t.copy(
        "Documents/Finance/bank-2025.csv",
        "Old/Documents/Finance/bank-2025.csv",
    );
    t.copy(
        "Documents/Finance/notes.txt",
        "Old/Documents/Finance/notes.txt",
    );
    let cut = stmt.len() * 7 / 10; // older statement: fewer rows
    t.truncated_copy(
        "Documents/Finance/bank-2026.csv",
        "Old/Documents/Finance/bank-2026.csv",
        cut,
    );
    folders.push(expect(
        "Documents/Finance",
        "Old/Documents/Finance",
        "contains",
        "backup lacks tax-2025.pdf and holds an older bank-2026.csv",
    ));

    // --- Downloads: interrupted download, re-downloaded installer ------------------
    let movie_size = rng.range(1024 * KIB, 2048 * KIB);
    t.write(
        "Downloads/holiday.mp4",
        &content::mp4(&mut rng.fork(), movie_size),
    );
    t.truncated_copy(
        "Downloads/holiday.mp4",
        "Downloads/holiday.mp4.part",
        movie_size * 4 / 10,
    );
    t.write(
        "Downloads/setup.exe",
        &content::binary(&mut rng.fork(), 700 * KIB),
    );
    t.copy("Downloads/setup.exe", "Downloads/setup (1).exe");

    // --- Music: second copy of the album with one track incomplete, one missing ---
    let album = "Music/Artist/Album";
    let tracks = rng.range(6, 10);
    for i in 0..tracks {
        let size = rng.range(300 * KIB, 900 * KIB);
        let title = format!("Track {}", i + 1);
        t.write(
            format!("{album}/{:02} - Song.mp3", i + 1),
            &content::mp3(&mut rng.fork(), size, &title),
        );
    }
    let album2 = "Music/Artist/Album (2)";
    for i in 0..tracks - 1 {
        let f = format!("{:02} - Song.mp3", i + 1);
        if i == 1 {
            let len = t.read(format!("{album}/{f}")).len();
            t.truncated_copy(format!("{album}/{f}"), format!("{album2}/{f}"), len / 2);
        } else {
            t.copy(format!("{album}/{f}"), format!("{album2}/{f}"));
        }
    }
    folders.push(expect(
        album,
        album2,
        "contains",
        "second copy is incomplete",
    ));

    // --- Logs: rotated log grows, backup holds the older state -----------------------
    let log = content::log(&mut rng.fork(), 4000);
    t.write("Backup/logs/app.log", &log);
    t.appended_copy(
        "Backup/logs/app.log",
        "Projects/app/logs/app.log",
        &content::log(&mut rng.fork(), 300),
    );
    t.write(
        "Projects/app/logs/error.log",
        &content::log(&mut rng.fork(), 50),
    );

    // --- Small files and empty markers --------------------------------------------------
    let note = content::text(&mut rng.fork(), 2 * KIB);
    t.write("Desktop/todo.txt", &note);
    t.write("Documents/todo.txt", &note);
    for d in ["Pictures/2023/Summer", "Projects/app", "Downloads"] {
        t.write(format!("{d}/.keep"), b"");
    }

    // --- Unique letters (noise) -----------------------------------------------------------
    for i in 0..rng.range(5, 10) * scale {
        let size = rng.range(KIB, 80 * KIB);
        t.write(
            format!("Documents/Letters/letter-{i:03}.txt"),
            &content::text(&mut rng.fork(), size),
        );
    }

    Library { tree: t, folders }
}

/// What [`generate_bulk`] planted.
#[derive(Debug, Default, Clone, Copy)]
pub struct BulkStats {
    pub files: usize,
    pub bytes: u64,
    /// Extra identical copies of an existing file.
    pub copies: usize,
    /// Truncated copies (each ≥ the 50 KiB prefix).
    pub truncated: usize,
}

/// Many files with a realistic size distribution (most small, a long tail of
/// large ones), spread over nested folders; ~8 % identical copies and ~2 %
/// truncated copies. For throughput tests at scale.
pub fn generate_bulk(t: &Tree, seed: u64, files: usize) -> BulkStats {
    let mut rng = Rng::new(seed);
    let mut st = BulkStats::default();
    let mut originals: Vec<(String, usize)> = Vec::new();
    for i in 0..files {
        let dir = format!("d{:03}/s{:02}", rng.range(0, 200), rng.range(0, 20));
        let name = format!("{dir}/f{i:07}.dat");
        let roll = rng.range(0, 100);
        if roll < 8 && !originals.is_empty() {
            let (src, _) = rng.pick(&originals).clone();
            let n = t.copy(&src, &name).metadata().unwrap().len();
            st.copies += 1;
            st.bytes += n;
        } else if roll < 10 && originals.iter().any(|(_, s)| *s > 2 * PREFIX) {
            let (src, size) = loop {
                let c = rng.pick(&originals).clone();
                if c.1 > 2 * PREFIX {
                    break c;
                }
            };
            let cut = rng.range(PREFIX, size);
            t.truncated_copy(&src, &name, cut);
            st.truncated += 1;
            st.bytes += cut as u64;
        } else {
            // ~70 % < 64 KiB, ~25 % < 1 MiB, ~5 % up to 16 MiB
            let size = match rng.range(0, 100) {
                0..70 => rng.range(1, 64 * KIB),
                70..95 => rng.range(64 * KIB, 1024 * KIB),
                _ => rng.range(1024 * KIB, 16 * 1024 * KIB),
            };
            t.write(&name, &rng.bytes(size));
            originals.push((name, size));
            st.bytes += size as u64;
        }
        st.files += 1;
    }
    st
}
