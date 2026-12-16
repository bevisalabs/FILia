//! Writes the generated test library to a directory, e.g. for UI tests or demos:
//!
//! ```sh
//! cargo run -p filia-testkit --example make_library -- /tmp/demo-library [seed] [scale]
//! ```

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args
        .next()
        .expect("usage: make_library <empty dir> [seed] [scale]");
    let seed = args.next().map_or(1, |s| s.parse().expect("seed"));
    let scale = args.next().map_or(1, |s| s.parse().expect("scale"));
    let t = filia_testkit::Tree::persistent(std::path::Path::new(&dir));
    let lib = filia_testkit::generate_library_in(t, seed, scale);
    println!("{}", lib.tree.root().display());
}
