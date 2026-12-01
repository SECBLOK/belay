//! Reading the text in an image, so the router can classify it like any other
//! text (content kind [`crate::Kind::ImageOcr`]).
//!
//! belay-1 reads text only. Its training data for images was produced by
//! running an OCR engine over rendered pages and joining the lines it read in
//! reading order, so an [`Ocr`] implementation returns text in that same
//! shape: visual rows top to bottom separated by `\n`, and the pieces of one
//! row left to right separated by one space.

use std::fmt;

/// Why an image could not be read. The router treats every one of these as
/// "could not inspect" and, when enforcing, does not send the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcrError {
    /// Not an image this engine can decode (format, corrupt data, animation).
    Unsupported(String),
    /// Larger than the engine accepts.
    TooLarge(String),
    /// The engine failed.
    Internal(String),
}

impl fmt::Display for OcrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OcrError::Unsupported(m) => write!(f, "unsupported image: {m}"),
            OcrError::TooLarge(m) => write!(f, "image too large: {m}"),
            OcrError::Internal(m) => write!(f, "OCR failed: {m}"),
        }
    }
}

impl std::error::Error for OcrError {}

/// A local OCR engine.
pub trait Ocr: Send + Sync {
    /// The text in `image` (the bytes of a PNG, JPEG, GIF or WebP file), in
    /// reading order. Empty when the image holds no legible text.
    fn read(&self, image: &[u8]) -> Result<String, OcrError>;

    /// Names the engine in the startup message and the audit log, e.g.
    /// `"pp-ocrv3"`.
    fn engine_id(&self) -> &str;
}

/// One piece of text an engine read, with the corners of its box in image
/// pixels: top-left, top-right, bottom-right, bottom-left (following the
/// text's slant).
#[derive(Debug, Clone, PartialEq)]
pub struct OcrLine {
    pub text: String,
    pub quad: [(f32, f32); 4],
}

/// Join OCR lines into text the way belay-1's training data was built: the
/// page is de-skewed by the median line angle, lines are grouped into visual
/// rows (a line joins a row when its centre is within half a line height of
/// the row's mean centre), rows go top to bottom and the lines of a row left
/// to right. Rows are separated by `\n` and the lines of a row by one space.
/// Lines whose text is empty or only whitespace are dropped.
pub fn reading_order_text(lines: &[OcrLine]) -> String {
    struct Item<'a> {
        text: &'a str,
        left: (f32, f32),
        right: (f32, f32),
        h: f32,
        x: f32,
        y: f32,
    }
    let mut items: Vec<Item> = lines
        .iter()
        .filter(|l| !l.text.trim().is_empty())
        .map(|l| {
            let [a, b, c, d] = l.quad;
            let left = ((a.0 + d.0) / 2.0, (a.1 + d.1) / 2.0);
            let right = ((b.0 + c.0) / 2.0, (b.1 + c.1) / 2.0);
            let h = ((d.0 - a.0).hypot(d.1 - a.1) + (c.0 - b.0).hypot(c.1 - b.1)) / 2.0;
            Item { text: &l.text, left, right, h, x: 0.0, y: 0.0 }
        })
        .collect();
    if items.is_empty() {
        return String::new();
    }
    let mut angles: Vec<f32> = items.iter().map(|it| (it.right.1 - it.left.1).atan2(it.right.0 - it.left.0)).collect();
    angles.sort_by(|a, b| a.total_cmp(b));
    let th = angles[angles.len() / 2];
    let (c, s) = ((-th).cos(), (-th).sin());
    for it in &mut items {
        let (mx, my) = ((it.left.0 + it.right.0) / 2.0, (it.left.1 + it.right.1) / 2.0);
        it.x = c * it.left.0 - s * it.left.1;
        it.y = s * mx + c * my;
    }
    items.sort_by(|a, b| a.y.total_cmp(&b.y));
    let mut rows: Vec<Vec<Item>> = Vec::new();
    for it in items {
        let row = rows.iter_mut().find(|row| {
            let ry = row.iter().map(|x| x.y).sum::<f32>() / row.len() as f32;
            (it.y - ry).abs() < 0.5 * it.h.max(row[0].h)
        });
        match row {
            Some(row) => row.push(it),
            None => rows.push(vec![it]),
        }
    }
    let mut out = String::new();
    for (r, row) in rows.iter_mut().enumerate() {
        if r > 0 {
            out.push('\n');
        }
        row.sort_by(|a, b| a.x.total_cmp(&b.x));
        for (j, it) in row.iter().enumerate() {
            if j > 0 {
                out.push(' ');
            }
            out.push_str(it.text);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(text: &str, x: f32, y: f32, w: f32, h: f32) -> OcrLine {
        OcrLine { text: text.to_string(), quad: [(x, y), (x + w, y), (x + w, y + h), (x, y + h)] }
    }

    #[test]
    fn rows_go_top_to_bottom_and_lines_left_to_right() {
        let lines = [
            line("DOB: 03/14/1987", 300.0, 52.0, 200.0, 20.0),
            line("Invoice", 10.0, 10.0, 100.0, 20.0),
            line("Name: A. Example", 10.0, 50.0, 250.0, 20.0),
            line("   ", 10.0, 90.0, 50.0, 20.0),
        ];
        assert_eq!(reading_order_text(&lines), "Invoice\nName: A. Example DOB: 03/14/1987");
    }

    #[test]
    fn a_tilted_page_keeps_its_rows() {
        // Two rows of two lines each, on a page rotated by about 6 degrees: on the unrotated
        // axes the right half of row 1 sits lower than the left half of row 2.
        let t = 0.105f32;
        let rot = |x: f32, y: f32| (x * t.cos() - y * t.sin(), x * t.sin() + y * t.cos());
        let tilted = |text: &str, x: f32, y: f32| {
            let (w, h) = (300.0, 20.0);
            OcrLine { text: text.to_string(), quad: [rot(x, y), rot(x + w, y), rot(x + w, y + h), rot(x, y + h)] }
        };
        let lines = [tilted("b", 600.0, 0.0), tilted("c", 0.0, 40.0), tilted("a", 0.0, 0.0), tilted("d", 600.0, 40.0)];
        assert_eq!(reading_order_text(&lines), "a b\nc d");
    }

    #[test]
    fn nothing_legible_is_empty_text() {
        assert_eq!(reading_order_text(&[]), "");
        assert_eq!(reading_order_text(&[line(" ", 0.0, 0.0, 5.0, 5.0)]), "");
    }
}
