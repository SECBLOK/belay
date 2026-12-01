//! Read images with the OCR engine and print (or save) the text, to check the
//! engine against the reference (RapidOCR 1.2.3) or to see what the router
//! would classify for an image.
//!
//!     cargo run --release --features classifier-onnx --example ocr_read -- <ocr dir> [--out <dir>] <image>...
//!
//! With `--out`, each image's text is written to `<dir>/<image file name>.txt`
//! and only its size and timing are printed.

use std::path::PathBuf;
use std::time::Instant;

use belay_classifier::{Ocr, PpOcr};

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(dir) = args.next() else {
        eprintln!("usage: ocr_read <ocr dir> [--out <dir>] <image>...");
        std::process::exit(2);
    };
    let mut rest: Vec<String> = args.collect();
    let out_dir = (rest.first().map(String::as_str) == Some("--out")).then(|| {
        rest.remove(0);
        PathBuf::from(rest.remove(0))
    });
    let t = Instant::now();
    let ocr = match PpOcr::load(&dir) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ocr_read: {e}");
            std::process::exit(1);
        }
    };
    eprintln!("loaded {} from {dir} in {} ms", ocr.engine_id(), t.elapsed().as_millis());
    for path in rest {
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{path}: {e}");
                continue;
            }
        };
        let t = Instant::now();
        match ocr.read(&bytes) {
            Ok(text) => {
                let ms = t.elapsed().as_millis();
                match &out_dir {
                    Some(d) => {
                        let name = PathBuf::from(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        let _ = std::fs::create_dir_all(d);
                        if let Err(e) = std::fs::write(d.join(format!("{name}.txt")), &text) {
                            eprintln!("{path}: {e}");
                        }
                        println!("{path}: {} chars, {} lines, {ms} ms", text.chars().count(), text.lines().count());
                    }
                    None => println!("== {path} ({ms} ms)\n{text}"),
                }
            }
            Err(e) => println!("{path}: {e}"),
        }
    }
}
