use flate2::{write::GzEncoder, Compression};
use std::{
    env,
    fs::{self, File},
    io::Write,
    path::Path,
};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=partitions.csv");
    println!("cargo:rerun-if-changed=assets/portal.html");

    let html = fs::read("assets/portal.html").expect("missing assets/portal.html");
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR not set");
    let dest_path = Path::new(&out_dir).join("portal.html.gz");

    let out_file = File::create(&dest_path).expect("failed to create portal.html.gz");
    let mut encoder = GzEncoder::new(out_file, Compression::best());
    encoder
        .write_all(&html)
        .expect("failed to compress assets/portal.html");
    encoder.finish().expect("failed to finish gzip stream");
}
