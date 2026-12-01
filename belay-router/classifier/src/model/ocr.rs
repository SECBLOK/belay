//! The PP-OCRv3 OCR engine: a port of RapidOCR 1.2.3 (`rapidocr_onnxruntime`,
//! Apache-2.0), the engine belay-1's `image_ocr` training and evaluation data
//! was read with, running the same three ONNX models (PaddleOCR's PP-OCRv3
//! text detector and recogniser and its text-direction classifier,
//! Apache-2.0) on the ONNX Runtime the model classifier already loads.
//!
//! The steps and every constant are RapidOCR 1.2.3's defaults, so the text
//! belay-1 is given has the errors it was trained on:
//!
//! 1. detect text regions (image resized so its short side is at least 736 and
//!    both sides are multiples of 32; regions are the connected parts of the
//!    thresholded, dilated probability map, boxed, scored and grown);
//! 2. cut each region out and straighten it;
//! 3. turn regions the direction classifier reads as upside down;
//! 4. recognise each region's text (CTC, greedy) and drop reads scored under 0.5;
//! 5. join the reads in reading order ([`crate::ocr::reading_order_text`]).
//!
//! How close the port is: on 103 synthetic test images (rendered pages as
//! screenshots, scans, faxes, photocopies and phone photos) the text read is
//! 98.7% the same as the reference's, character for character, on average;
//! 99.9% on screenshots, 99.5% on scans, 96.9% on photocopies (measured
//! 2026-12-01 with `examples/ocr_read.rs`). Resizing, the box score and the box growing step
//! reproduce OpenCV and Clipper exactly, because a box one pixel off reads
//! differently. What still differs: the rectangle around a tilted region and
//! the bicubic warp that straightens it are computed in a different order of
//! floating-point operations, and holes inside a text region are not boxed
//! separately. Images whose long side is over [`MAX_SIDE`] are shrunk first.
//!
//! The models always run on the CPU: their input sizes change with every
//! image, which DirectML handles badly, and they are small.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;

use super::ocr_image::{self as img, Bgr, Pt};
use super::runtime::{ort_env, sha256_file};
use crate::ocr::{reading_order_text, Ocr, OcrError, OcrLine};

/// The folder name of the OCR models inside a models folder.
pub const OCR_DIR_NAME: &str = "belay-ocr";

/// The model files and their SHA-256 (the files in the `rapidocr_onnxruntime`
/// 1.2.3 wheel). A folder whose files differ is not loaded.
pub const OCR_FILES: [(&str, &str); 3] = [
    ("ch_PP-OCRv3_det_infer.onnx", "3439588c030faea393a54515f51e983d8e155b19a2e8aba7891934c1cf0de526"),
    ("ch_ppocr_mobile_v2.0_cls_infer.onnx", "e47acedf663230f8863ff1ab0e64dd2d82b838fceb5957146dab185a89d6215c"),
    ("ch_PP-OCRv3_rec_infer.onnx", "897a3ededb38fee0dae2c1ccee38241f37df202c9509e3abca02e9217c5ee615"),
];

/// Images with a longer side are shrunk to this before OCR, to bound time and memory.
pub const MAX_SIDE: usize = 2560;

// RapidOCR 1.2.3 `config.yaml`.
const MIN_HEIGHT: usize = 30;
const WIDTH_HEIGHT_RATIO: f32 = 8.0;
const TEXT_SCORE: f32 = 0.5;
const DET_LIMIT_SIDE: usize = 736;
const DET_THRESH: f32 = 0.3;
const DET_BOX_THRESH: f32 = 0.5;
const DET_MAX_CANDIDATES: usize = 1000;
const DET_UNCLIP_RATIO: f64 = 1.6;
const DET_MIN_SIZE: f32 = 3.0;
const DET_MEAN: [f32; 3] = [0.485, 0.456, 0.406];
const DET_STD: [f32; 3] = [0.229, 0.224, 0.225];
const CLS_SHAPE: (usize, usize) = (48, 192);
const CLS_THRESH: f32 = 0.9;
const REC_HEIGHT: usize = 48;
const REC_BATCH: usize = 6;

fn internal(e: impl std::fmt::Display) -> OcrError {
    OcrError::Internal(e.to_string())
}

struct Models {
    det: Session,
    cls: Session,
    rec: Session,
}

/// The OCR engine. Loading checks the model files against [`OCR_FILES`].
pub struct PpOcr {
    models: Mutex<Models>,
    /// The recogniser's characters: index 0 is the CTC blank.
    chars: Vec<String>,
    dir: PathBuf,
}

impl PpOcr {
    /// Whether `dir` holds the three model files (their hashes are checked by [`PpOcr::load`]).
    pub fn installed(dir: &Path) -> bool {
        OCR_FILES.iter().all(|(name, _)| dir.join(name).is_file())
    }

    /// Load the engine from `dir`. Fails when a file is missing or differs from
    /// the pinned hash, or when no ONNX Runtime library is found (the same
    /// search as for belay-1).
    pub fn load(dir: impl Into<PathBuf>) -> Result<PpOcr, String> {
        let dir: PathBuf = dir.into();
        for (name, want) in OCR_FILES {
            let got = sha256_file(&dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
            if got != want {
                return Err(format!("{name}: SHA-256 differs from the pinned OCR model"));
            }
        }
        let env = ort_env(&dir).map_err(|e| e.to_string())?;
        let open = |name: &str| -> Result<Session, String> {
            Session::builder(env)
                .map_err(|e| e.to_string())?
                .with_optimization_level(GraphOptimizationLevel::Level3)
                .map_err(|e| e.to_string())?
                .commit_from_file(dir.join(name))
                .map_err(|e| format!("{name}: {e}"))
        };
        let (det, cls, rec) = (open(OCR_FILES[0].0)?, open(OCR_FILES[1].0)?, open(OCR_FILES[2].0)?);
        // The recogniser carries its character list; the reference adds the blank before it
        // and a space after it.
        let listed = rec
            .metadata()
            .map_err(|e| e.to_string())?
            .custom("character")
            .ok_or("the recognition model has no character list")?;
        let mut chars = vec!["blank".to_string()];
        chars.extend(python_splitlines(&listed));
        chars.push(" ".to_string());
        Ok(PpOcr { models: Mutex::new(Models { det, cls, rec }), chars, dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Every piece of text in one image, with its box. Not in reading order.
    pub fn lines(&self, image: &Bgr) -> Result<Vec<OcrLine>, OcrError> {
        let mut m = self.models.lock().map_err(|_| internal("OCR session poisoned"))?;
        let (w, h) = (image.w, image.h);
        let no_detection = h <= MIN_HEIGHT || w as f32 / h as f32 > WIDTH_HEIGHT_RATIO;
        let (quads, mut crops): (Vec<[Pt; 4]>, Vec<Bgr>) = if no_detection {
            // A strip this low or wide is read as one line.
            (vec![[(0.0, 0.0), (w as f32, 0.0), (w as f32, h as f32), (0.0, h as f32)]], vec![image.clone()])
        } else {
            let quads = sorted_boxes(detect(&mut m.det, image)?);
            let crops: Vec<Option<Bgr>> = quads.iter().map(|q| img::crop_quad(image, q)).collect();
            quads.into_iter().zip(crops).filter_map(|(q, c)| c.map(|c| (q, c))).unzip()
        };
        if crops.is_empty() {
            return Ok(Vec::new());
        }
        for crop in &mut crops {
            if upside_down(&mut m.cls, crop)? {
                *crop = crop.rot180();
            }
        }
        let read = recognise(&mut m.rec, &crops, &self.chars)?;
        Ok(quads
            .into_iter()
            .zip(read)
            .filter(|(_, (_, score))| *score >= TEXT_SCORE)
            .map(|(quad, (text, _))| OcrLine { text, quad })
            .collect())
    }
}

impl Ocr for PpOcr {
    fn read(&self, image: &[u8]) -> Result<String, OcrError> {
        let mut texts = Vec::new();
        for frame in img::decode(image)? {
            let long = frame.w.max(frame.h);
            let frame = if long > MAX_SIDE {
                let k = MAX_SIDE as f64 / long as f64;
                frame.resize(((frame.w as f64 * k) as usize).max(1), ((frame.h as f64 * k) as usize).max(1))
            } else {
                frame
            };
            let text = reading_order_text(&self.lines(&frame)?);
            if !text.is_empty() {
                texts.push(text);
            }
        }
        Ok(texts.join("\n"))
    }

    fn engine_id(&self) -> &str {
        "pp-ocrv3"
    }
}

/// Python's `str.splitlines()`, which the reference parses the character list with.
fn python_splitlines(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    let mut pending = false;
    while let Some(c) = chars.next() {
        pending = true;
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(std::mem::take(&mut cur));
                pending = false;
            }
            '\n' | '\u{0b}' | '\u{0c}' | '\u{1c}' | '\u{1d}' | '\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}' => {
                out.push(std::mem::take(&mut cur));
                pending = false;
            }
            c => cur.push(c),
        }
    }
    if pending {
        out.push(cur);
    }
    out
}

/// Python's `round()`: halves go to the even neighbour.
fn round_half_even(v: f64) -> f64 {
    let r = v.round();
    if (v - v.trunc()).abs() == 0.5 && r % 2.0 != 0.0 {
        r - v.signum()
    } else {
        r
    }
}

fn run(session: &mut Session, shape: [usize; 4], data: Vec<f32>) -> Result<(Vec<usize>, Vec<f32>), OcrError> {
    let dims: Vec<i64> = shape.iter().map(|&d| d as i64).collect();
    let input = Tensor::from_array((dims, data)).map_err(internal)?;
    let out = session.run(ort::inputs!["x" => input]).map_err(internal)?;
    let (dims, values) = out[0].try_extract_tensor::<f32>().map_err(internal)?;
    Ok((dims.iter().map(|&d| d as usize).collect(), values.to_vec()))
}

/// `(pixel / 255 - 0.5) / 0.5` for each channel, resized to `height` and at most
/// `width` wide, padded with zeros on the right: the layout the direction
/// classifier and the recogniser take. Writes one image of a `[n, 3, height, width]` batch.
fn fill_line(dst: &mut [f32], crop: &Bgr, height: usize, width: usize) {
    let ratio = crop.w as f32 / crop.h as f32;
    let resized_w = ((height as f32 * ratio).ceil() as usize).clamp(1, width);
    let r = crop.resize(resized_w, height);
    for c in 0..3 {
        for y in 0..height {
            for x in 0..resized_w {
                dst[(c * height + y) * width + x] = (r.at(x, y)[c] as f32 / 255.0 - 0.5) / 0.5;
            }
        }
    }
}

/// Text regions of `image` as quadrilaterals (top-left, top-right, bottom-right, bottom-left).
fn detect(det: &mut Session, image: &Bgr) -> Result<Vec<[Pt; 4]>, OcrError> {
    let (h, w) = (image.h, image.w);
    let ratio = if h.min(w) < DET_LIMIT_SIDE { DET_LIMIT_SIDE as f64 / h.min(w) as f64 } else { 1.0 };
    let side = |v: usize| (round_half_even((v as f64 * ratio).trunc() / 32.0) * 32.0) as usize;
    let (rh, rw) = (side(h), side(w));
    if rh == 0 || rw == 0 {
        return Ok(Vec::new());
    }
    let resized = image.resize(rw, rh);
    let mut input = vec![0f32; 3 * rh * rw];
    for c in 0..3 {
        for y in 0..rh {
            for x in 0..rw {
                input[(c * rh + y) * rw + x] = (resized.at(x, y)[c] as f32 / 255.0 - DET_MEAN[c]) / DET_STD[c];
            }
        }
    }
    let (dims, prob) = run(det, [1, 3, rh, rw], input)?;
    let (ph, pw) = match dims.as_slice() {
        [_, _, ph, pw] => (*ph, *pw),
        _ => return Err(internal("unexpected detector output")),
    };
    if prob.len() < ph * pw || ph == 0 || pw == 0 {
        return Err(internal("unexpected detector output"));
    }
    // Threshold, then dilate with a 2x2 block anchored at its bottom-right.
    let text: Vec<bool> = prob[..ph * pw].iter().map(|&p| p > DET_THRESH).collect();
    let mut mask = vec![false; ph * pw];
    for y in 0..ph {
        for x in 0..pw {
            mask[y * pw + x] = text[y * pw + x]
                || (x > 0 && text[y * pw + x - 1])
                || (y > 0 && text[(y - 1) * pw + x])
                || (x > 0 && y > 0 && text[(y - 1) * pw + x - 1]);
        }
    }

    let mut boxes = Vec::new();
    for region in img::components(&mask, pw, ph).into_iter().take(DET_MAX_CANDIDATES) {
        let pts: Vec<Pt> = region.iter().map(|&(x, y)| (x as f32, y as f32)).collect();
        let rect = img::min_area_rect(&pts);
        if rect.short_side() < DET_MIN_SIZE {
            continue;
        }
        let corners = img::order_corners(rect.corners());
        if img::mean_inside(&prob, pw, ph, &corners) < DET_BOX_THRESH {
            continue;
        }
        // Grow the box: the detector marks the core of the text, not its full extent.
        let (area, perimeter) = img::area_and_perimeter(&corners);
        let outline = img::offset_polygon(&corners, area * DET_UNCLIP_RATIO / perimeter);
        if outline.is_empty() {
            continue;
        }
        let grown = img::min_area_rect(&outline);
        if grown.short_side() < DET_MIN_SIZE + 2.0 {
            continue;
        }
        // To source pixels, as whole numbers (in `f32`, as the reference computes it).
        let scaled = img::order_corners(grown.corners()).map(|(x, y)| {
            (
                (x / pw as f32 * w as f32).round_ties_even().clamp(0.0, w as f32),
                (y / ph as f32 * h as f32).round_ties_even().clamp(0.0, h as f32),
            )
        });
        // `filter_tag_det_res`: corners in order, inside the image, and not a sliver.
        let mut by_x = scaled;
        by_x.sort_by(|a, b| a.0.total_cmp(&b.0));
        let (tl, bl) = if by_x[0].1 <= by_x[1].1 { (by_x[0], by_x[1]) } else { (by_x[1], by_x[0]) };
        let (tr, br) = if by_x[2].1 <= by_x[3].1 { (by_x[2], by_x[3]) } else { (by_x[3], by_x[2]) };
        let quad = [tl, tr, br, bl].map(|(x, y)| (x.clamp(0.0, w as f32 - 1.0).trunc(), y.clamp(0.0, h as f32 - 1.0).trunc()));
        let width = (quad[0].0 - quad[1].0).hypot(quad[0].1 - quad[1].1) as i32;
        let height = (quad[0].0 - quad[3].0).hypot(quad[0].1 - quad[3].1) as i32;
        if width <= 3 || height <= 3 {
            continue;
        }
        boxes.push(quad);
    }
    Ok(boxes)
}

/// The reference's `sorted_boxes`: top to bottom, then left to right, with one
/// pass that swaps neighbours on the same line (tops within 10 pixels).
fn sorted_boxes(mut boxes: Vec<[Pt; 4]>) -> Vec<[Pt; 4]> {
    boxes.sort_by(|a, b| a[0].1.total_cmp(&b[0].1).then(a[0].0.total_cmp(&b[0].0)));
    for i in 0..boxes.len().saturating_sub(1) {
        if (boxes[i + 1][0].1 - boxes[i][0].1).abs() < 10.0 && boxes[i + 1][0].0 < boxes[i][0].0 {
            boxes.swap(i, i + 1);
        }
    }
    boxes
}

/// Whether the direction classifier reads `crop` as turned 180 degrees.
fn upside_down(cls: &mut Session, crop: &Bgr) -> Result<bool, OcrError> {
    let (h, w) = CLS_SHAPE;
    let mut input = vec![0f32; 3 * h * w];
    fill_line(&mut input, crop, h, w);
    let (_, p) = run(cls, [1, 3, h, w], input)?;
    Ok(p.len() >= 2 && p[1] > p[0] && p[1] > CLS_THRESH)
}

/// Recognise each crop: `(text, score)` per crop, in the order given. Crops are
/// batched by width, six at a time, each batch as wide as its widest crop, as
/// the reference does (the padding a crop gets is part of what the model sees).
fn recognise(rec: &mut Session, crops: &[Bgr], chars: &[String]) -> Result<Vec<(String, f32)>, OcrError> {
    let ratio = |c: &Bgr| c.w as f32 / c.h as f32;
    let mut order: Vec<usize> = (0..crops.len()).collect();
    order.sort_by(|&a, &b| ratio(&crops[a]).total_cmp(&ratio(&crops[b])));
    let mut out = vec![(String::new(), 0.0f32); crops.len()];
    for batch in order.chunks(REC_BATCH) {
        let widest = batch.iter().map(|&i| ratio(&crops[i])).fold(0.0f32, f32::max);
        let width = ((REC_HEIGHT as f32 * widest) as usize).max(1);
        let per = 3 * REC_HEIGHT * width;
        let mut input = vec![0f32; batch.len() * per];
        for (n, &i) in batch.iter().enumerate() {
            fill_line(&mut input[n * per..(n + 1) * per], &crops[i], REC_HEIGHT, width);
        }
        let (dims, prob) = run(rec, [batch.len(), 3, REC_HEIGHT, width], input)?;
        let (steps, classes) = match dims.as_slice() {
            [n, t, c] if *n == batch.len() && *c == chars.len() => (*t, *c),
            _ => return Err(internal("unexpected recogniser output")),
        };
        for (n, &i) in batch.iter().enumerate() {
            let (mut text, mut total, mut kept, mut last) = (String::new(), 0.0f64, 0usize, usize::MAX);
            for t in 0..steps {
                let row = &prob[(n * steps + t) * classes..(n * steps + t + 1) * classes];
                let best = (0..classes).fold(0, |b, k| if row[k] > row[b] { k } else { b });
                // CTC: skip the blank, and a class repeated from the step before.
                if best != 0 && best != last {
                    text.push_str(&chars[best]);
                    total += row[best] as f64;
                    kept += 1;
                }
                last = best;
            }
            // The reference averages over one extra, empty entry.
            out[i] = (text, (total / (kept + 1) as f64) as f32);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitlines_and_rounding_match_python() {
        assert_eq!(python_splitlines("a\nb\r\nc\u{2028}d\n"), ["a", "b", "c", "d"]);
        assert_eq!(python_splitlines("a\n\nb"), ["a", "", "b"]);
        assert_eq!(python_splitlines(""), Vec::<String>::new());
        assert_eq!([0.5, 1.5, 2.5, 22.5, 23.0, 23.4, 23.6].map(round_half_even), [0.0, 2.0, 2.0, 22.0, 23.0, 23.0, 24.0]);
    }

    #[test]
    fn boxes_sort_top_to_bottom_then_left_to_right() {
        let b = |x: f32, y: f32| [(x, y), (x + 50.0, y), (x + 50.0, y + 20.0), (x, y + 20.0)];
        // The second box starts 4 pixels higher than the first but is to its right, on the same line.
        let sorted = sorted_boxes(vec![b(10.0, 100.0), b(200.0, 6.0), b(10.0, 10.0)]);
        assert_eq!(sorted.iter().map(|q| q[0]).collect::<Vec<_>>(), [(10.0, 10.0), (200.0, 6.0), (10.0, 100.0)]);
    }

    #[test]
    fn a_folder_without_the_models_does_not_load() {
        let dir = std::env::temp_dir().join("belay-no-ocr-models-here");
        assert!(!PpOcr::installed(&dir));
        assert!(PpOcr::load(&dir).is_err());
    }
}
