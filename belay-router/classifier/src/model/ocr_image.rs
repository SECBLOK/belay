//! Image operations for the OCR engine ([`super::ocr`]): decoding, resizing,
//! warping, and the geometry of text regions. Each one follows the OpenCV call
//! the reference engine makes (RapidOCR 1.2.3, see `super::ocr`), closely
//! enough that the text read matches; results are not bit-identical to OpenCV.

use std::io::Cursor;

use image::codecs::gif::GifDecoder;
use image::codecs::jpeg::JpegDecoder;
use image::codecs::png::PngDecoder;
use image::codecs::webp::WebPDecoder;
use image::{AnimationDecoder, DynamicImage, ImageDecoder, ImageFormat};

use crate::ocr::OcrError;

/// An 8-bit image, rows top to bottom, 3 bytes per pixel in B, G, R order (the
/// order the reference engine's models were fed).
#[derive(Clone)]
pub struct Bgr {
    pub w: usize,
    pub h: usize,
    pub px: Vec<u8>,
}

impl Bgr {
    pub fn new(w: usize, h: usize) -> Bgr {
        Bgr { w, h, px: vec![0; w * h * 3] }
    }

    #[inline]
    pub fn at(&self, x: usize, y: usize) -> [u8; 3] {
        let i = (y * self.w + x) * 3;
        [self.px[i], self.px[i + 1], self.px[i + 2]]
    }

    #[inline]
    fn put(&mut self, x: usize, y: usize, v: [u8; 3]) {
        let i = (y * self.w + x) * 3;
        self.px[i..i + 3].copy_from_slice(&v);
    }

    fn from_dynamic(img: DynamicImage) -> Bgr {
        // Alpha is dropped, not composited (as PIL's `convert("RGB")` does in the reference).
        let rgb = img.to_rgb8();
        let (w, h) = (rgb.width() as usize, rgb.height() as usize);
        let mut px = rgb.into_raw();
        for p in px.chunks_exact_mut(3) {
            p.swap(0, 2);
        }
        Bgr { w, h, px }
    }

    /// `np.rot90`: a quarter turn counter-clockwise.
    pub fn rot90(&self) -> Bgr {
        let mut out = Bgr::new(self.h, self.w);
        for i in 0..self.w {
            for j in 0..self.h {
                out.put(j, i, self.at(self.w - 1 - i, j));
            }
        }
        out
    }

    /// `cv2.rotate(img, ROTATE_180)`.
    pub fn rot180(&self) -> Bgr {
        let mut out = Bgr::new(self.w, self.h);
        for y in 0..self.h {
            for x in 0..self.w {
                out.put(self.w - 1 - x, self.h - 1 - y, self.at(x, y));
            }
        }
        out
    }

    /// `cv2.resize(img, (nw, nh))` with its default bilinear interpolation, in
    /// OpenCV's own arithmetic so the models see the pixels they saw in the
    /// reference: positions in `f32`, weights as 11-bit fixed point, pixel
    /// centres aligned, no smoothing when shrinking. Past the left and right
    /// edges the nearest column is used alone; past the top and bottom the
    /// nearest row is used for both taps with the weights unchanged. Identical
    /// to OpenCV 5.0.0's portable code path on the images it was checked with.
    pub fn resize(&self, nw: usize, nh: usize) -> Bgr {
        if nw == self.w && nh == self.h {
            return self.clone();
        }
        // (first tap, second tap, weight of the first, weight of the second)
        let taps = |n: usize, src: usize, rows: bool| -> Vec<(usize, usize, i64, i64)> {
            let scale = 1.0 / (n as f64 / src as f64);
            (0..n)
                .map(|d| {
                    let f = ((d as f64 + 0.5) * scale - 0.5) as f32;
                    let mut s = f.floor();
                    let mut frac = f - s;
                    if !rows {
                        if s < 0.0 {
                            s = 0.0;
                            frac = 0.0;
                        }
                        if s >= (src - 1) as f32 {
                            s = (src - 1) as f32;
                            frac = 0.0;
                        }
                    }
                    let s = s as i64;
                    let clamp = |v: i64| v.clamp(0, src as i64 - 1) as usize;
                    let w1 = (frac * 2048.0).round_ties_even() as i64;
                    let w0 = ((1.0 - frac) * 2048.0).round_ties_even() as i64;
                    (clamp(s), clamp(s + 1), w0, w1)
                })
                .collect()
        };
        let (xs, ys) = (taps(nw, self.w, false), taps(nh, self.h, true));
        let mut out = Bgr::new(nw, nh);
        for (y, &(y0, y1, b0, b1)) in ys.iter().enumerate() {
            for (x, &(x0, x1, a0, a1)) in xs.iter().enumerate() {
                let (p00, p01, p10, p11) = (self.at(x0, y0), self.at(x1, y0), self.at(x0, y1), self.at(x1, y1));
                let mut v = [0u8; 3];
                for k in 0..3 {
                    let top = p00[k] as i64 * a0 + p01[k] as i64 * a1;
                    let bot = p10[k] as i64 * a0 + p11[k] as i64 * a1;
                    v[k] = ((((b0 * (top >> 4)) >> 16) + ((b1 * (bot >> 4)) >> 16) + 2) >> 2).clamp(0, 255) as u8;
                }
                out.put(x, y, v);
            }
        }
        out
    }
}

/// Most pixels an image may have (per frame) and most frames an animation may have.
const MAX_PIXELS: u64 = 40_000_000;
const MAX_FRAMES: usize = 8;

/// Decode a PNG, JPEG, GIF or WebP file. A GIF yields each of its frames (at
/// most [`MAX_FRAMES`]); an animated PNG or WebP is refused, since only its
/// first frame could be read.
pub fn decode(bytes: &[u8]) -> Result<Vec<Bgr>, OcrError> {
    let bad = |e: image::ImageError| OcrError::Unsupported(e.to_string());
    let check = |(w, h): (u32, u32)| {
        if w == 0 || h == 0 {
            return Err(OcrError::Unsupported("the image is empty".into()));
        }
        if w as u64 * h as u64 > MAX_PIXELS {
            return Err(OcrError::TooLarge(format!("{w}x{h} pixels")));
        }
        Ok(())
    };
    let format = image::guess_format(bytes).map_err(bad)?;
    let one = |img: DynamicImage| Ok(vec![Bgr::from_dynamic(img)]);
    match format {
        ImageFormat::Png => {
            let d = PngDecoder::new(Cursor::new(bytes)).map_err(bad)?;
            check(d.dimensions())?;
            if d.is_apng().map_err(bad)? {
                return Err(OcrError::Unsupported("animated PNG".into()));
            }
            one(DynamicImage::from_decoder(d).map_err(bad)?)
        }
        ImageFormat::Jpeg => {
            let d = JpegDecoder::new(Cursor::new(bytes)).map_err(bad)?;
            check(d.dimensions())?;
            one(DynamicImage::from_decoder(d).map_err(bad)?)
        }
        ImageFormat::WebP => {
            let d = WebPDecoder::new(Cursor::new(bytes)).map_err(bad)?;
            check(d.dimensions())?;
            if d.has_animation() {
                return Err(OcrError::Unsupported("animated WebP".into()));
            }
            one(DynamicImage::from_decoder(d).map_err(bad)?)
        }
        ImageFormat::Gif => {
            let d = GifDecoder::new(Cursor::new(bytes)).map_err(bad)?;
            check(d.dimensions())?;
            let mut frames = Vec::new();
            for f in d.into_frames() {
                if frames.len() == MAX_FRAMES {
                    return Err(OcrError::Unsupported(format!("animation with more than {MAX_FRAMES} frames")));
                }
                frames.push(Bgr::from_dynamic(DynamicImage::ImageRgba8(f.map_err(bad)?.into_buffer())));
            }
            if frames.is_empty() {
                return Err(OcrError::Unsupported("GIF without frames".into()));
            }
            Ok(frames)
        }
        other => Err(OcrError::Unsupported(format!("{other:?} files are not read"))),
    }
}

pub type Pt = (f32, f32);

fn dist(a: Pt, b: Pt) -> f32 {
    (a.0 - b.0).hypot(a.1 - b.1)
}

/// The 8-connected regions of a mask (`true` = text), each as its extreme
/// pixels per row: enough to bound it, since every pixel of a row lies between
/// that row's leftmost and rightmost one.
pub fn components(mask: &[bool], w: usize, h: usize) -> Vec<Vec<(i32, i32)>> {
    let mut seen = vec![false; mask.len()];
    let mut out = Vec::new();
    let mut stack = Vec::new();
    for start in 0..mask.len() {
        if !mask[start] || seen[start] {
            continue;
        }
        seen[start] = true;
        stack.push(start);
        let (mut y0, mut y1) = (start / w, start / w);
        let mut rows: Vec<(i32, i32)> = Vec::new(); // (min x, max x) by row, from y0
        let mut pixels: Vec<(usize, usize)> = Vec::new();
        while let Some(i) = stack.pop() {
            let (x, y) = (i % w, i / w);
            pixels.push((x, y));
            y0 = y0.min(y);
            y1 = y1.max(y);
            for ny in y.saturating_sub(1)..=(y + 1).min(h - 1) {
                for nx in x.saturating_sub(1)..=(x + 1).min(w - 1) {
                    let j = ny * w + nx;
                    if mask[j] && !seen[j] {
                        seen[j] = true;
                        stack.push(j);
                    }
                }
            }
        }
        rows.resize(y1 - y0 + 1, (i32::MAX, i32::MIN));
        for (x, y) in pixels {
            let r = &mut rows[y - y0];
            r.0 = r.0.min(x as i32);
            r.1 = r.1.max(x as i32);
        }
        let mut pts = Vec::with_capacity(rows.len() * 2);
        for (k, (lo, hi)) in rows.into_iter().enumerate() {
            let y = (y0 + k) as i32;
            pts.push((lo, y));
            if hi != lo {
                pts.push((hi, y));
            }
        }
        out.push(pts);
    }
    out
}

/// Convex hull (counter-clockwise in image coordinates, no repeated points).
fn hull(points: &[Pt]) -> Vec<Pt> {
    let mut p: Vec<Pt> = points.to_vec();
    p.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.total_cmp(&b.1)));
    p.dedup();
    if p.len() < 3 {
        return p;
    }
    let cross = |o: Pt, a: Pt, b: Pt| (a.0 - o.0) as f64 * (b.1 - o.1) as f64 - (a.1 - o.1) as f64 * (b.0 - o.0) as f64;
    let mut h: Vec<Pt> = Vec::with_capacity(p.len() * 2);
    for &q in &p {
        while h.len() >= 2 && cross(h[h.len() - 2], h[h.len() - 1], q) <= 0.0 {
            h.pop();
        }
        h.push(q);
    }
    let lower = h.len() + 1;
    for &q in p.iter().rev().skip(1) {
        while h.len() >= lower && cross(h[h.len() - 2], h[h.len() - 1], q) <= 0.0 {
            h.pop();
        }
        h.push(q);
    }
    h.pop();
    h
}

/// A rectangle at any angle: centre, the unit vector along its first side, and
/// its two side lengths (along that vector, and across it).
#[derive(Clone, Copy, Debug)]
pub struct Rect {
    pub centre: Pt,
    pub dir: Pt,
    pub along: f32,
    pub across: f32,
}

impl Rect {
    pub fn short_side(&self) -> f32 {
        self.along.min(self.across)
    }

    pub fn corners(&self) -> [Pt; 4] {
        let (ux, uy) = self.dir;
        let (vx, vy) = (-uy, ux);
        let (a, b) = (self.along / 2.0, self.across / 2.0);
        let (cx, cy) = self.centre;
        [
            (cx - ux * a - vx * b, cy - uy * a - vy * b),
            (cx + ux * a - vx * b, cy + uy * a - vy * b),
            (cx + ux * a + vx * b, cy + uy * a + vy * b),
            (cx - ux * a + vx * b, cy - uy * a + vy * b),
        ]
    }
}

/// `cv2.minAreaRect`: the smallest rectangle, at any angle, around `points`.
/// One of its sides lies along a side of the convex hull, so each hull side is tried.
pub fn min_area_rect(points: &[Pt]) -> Rect {
    let h = hull(points);
    match h.len() {
        0 => return Rect { centre: (0.0, 0.0), dir: (1.0, 0.0), along: 0.0, across: 0.0 },
        1 => return Rect { centre: h[0], dir: (1.0, 0.0), along: 0.0, across: 0.0 },
        _ => {}
    }
    let mut best: Option<(f64, Rect)> = None;
    for i in 0..h.len() {
        let (a, b) = (h[i], h[(i + 1) % h.len()]);
        let len = dist(a, b);
        if len == 0.0 {
            continue;
        }
        let (ux, uy) = ((b.0 - a.0) / len, (b.1 - a.1) / len);
        let (mut lo_u, mut hi_u, mut lo_v, mut hi_v) = (f32::MAX, f32::MIN, f32::MAX, f32::MIN);
        for &(x, y) in &h {
            let (pu, pv) = (x * ux + y * uy, -x * uy + y * ux);
            lo_u = lo_u.min(pu);
            hi_u = hi_u.max(pu);
            lo_v = lo_v.min(pv);
            hi_v = hi_v.max(pv);
        }
        let (along, across) = (hi_u - lo_u, hi_v - lo_v);
        let area = along as f64 * across as f64;
        if best.as_ref().is_none_or(|(best_area, _)| area < *best_area) {
            let (mu, mv) = ((lo_u + hi_u) / 2.0, (lo_v + hi_v) / 2.0);
            let centre = (mu * ux - mv * uy, mu * uy + mv * ux);
            best = Some((area, Rect { centre, dir: (ux, uy), along, across }));
        }
    }
    best.map(|(_, r)| r).unwrap_or(Rect { centre: h[0], dir: (1.0, 0.0), along: 0.0, across: 0.0 })
}

/// The reference's `get_mini_boxes` ordering of a rectangle's corners: top-left,
/// top-right, bottom-right, bottom-left, decided by x first.
pub fn order_corners(corners: [Pt; 4]) -> [Pt; 4] {
    let mut p = corners;
    p.sort_by(|a, b| a.0.total_cmp(&b.0));
    let (tl, bl) = if p[1].1 > p[0].1 { (p[0], p[1]) } else { (p[1], p[0]) };
    let (tr, br) = if p[3].1 > p[2].1 { (p[2], p[3]) } else { (p[3], p[2]) };
    [tl, tr, br, bl]
}

/// Area and perimeter of a polygon.
pub fn area_and_perimeter(p: &[Pt]) -> (f64, f64) {
    let (mut area, mut len) = (0.0f64, 0.0f64);
    for i in 0..p.len() {
        let (a, b) = (p[i], p[(i + 1) % p.len()]);
        area += a.0 as f64 * b.1 as f64 - b.0 as f64 * a.1 as f64;
        len += ((a.0 as f64 - b.0 as f64).powi(2) + (a.1 as f64 - b.1 as f64).powi(2)).sqrt();
    }
    (area.abs() / 2.0, len)
}

/// Clipper's rounding: halves away from zero.
fn clipper_round(v: f64) -> f64 {
    if v < 0.0 {
        (v - 0.5).trunc()
    } else {
        (v + 0.5).trunc()
    }
}

/// The reference's `unclip`: grow a polygon outward by `delta` with rounded
/// corners, as pyclipper's `PyclipperOffset` does with `JT_ROUND` (the Clipper
/// library's offsetter). Corners are truncated to whole pixels on the way in
/// and every output point is rounded to a whole pixel, which is why this is
/// reproduced step by step: a box one pixel taller or shorter reads
/// differently. Returns the grown outline's points (not cleaned up, which
/// does not change the rectangle around them); empty when the polygon
/// collapses to fewer than three distinct points. Checked against pyclipper
/// on random boxes (same rectangle around the result).
pub fn offset_polygon(corners: &[Pt], delta: f64) -> Vec<Pt> {
    let mut src: Vec<(f64, f64)> = Vec::with_capacity(corners.len());
    for &(x, y) in corners {
        let p = (x.trunc() as f64, y.trunc() as f64);
        if src.last() != Some(&p) {
            src.push(p);
        }
    }
    if src.len() > 1 && src.last() == src.first() {
        src.pop();
    }
    let n = src.len();
    if n < 3 || delta <= 0.0 {
        return Vec::new();
    }
    // Clipper offsets outward only for its positive orientation.
    let mut twice_area = 0.0;
    for i in 0..n {
        let j = (i + n - 1) % n;
        twice_area += (src[j].0 + src[i].0) * (src[j].1 - src[i].1);
    }
    if -twice_area * 0.5 < 0.0 {
        src.reverse();
    }
    let normals: Vec<(f64, f64)> = (0..n)
        .map(|i| {
            let ((x1, y1), (x2, y2)) = (src[i], src[(i + 1) % n]);
            let (dx, dy) = (x2 - x1, y2 - y1);
            let f = 1.0 / (dx * dx + dy * dy).sqrt();
            (dy * f, -dx * f)
        })
        .collect();
    // Arc steps for the default arc tolerance of a quarter pixel.
    let pi = std::f64::consts::PI;
    let mut steps = pi / (1.0 - 0.25 / delta).acos();
    if steps > delta * pi {
        steps = delta * pi;
    }
    let (m_sin, m_cos) = ((2.0 * pi / steps).sin(), (2.0 * pi / steps).cos());
    let steps_per_rad = steps / (2.0 * pi);
    let at = |p: (f64, f64), nrm: (f64, f64)| (clipper_round(p.0 + nrm.0 * delta) as f32, clipper_round(p.1 + nrm.1 * delta) as f32);
    let mut out = Vec::new();
    let mut k = n - 1;
    for j in 0..n {
        let mut sin_a = normals[k].0 * normals[j].1 - normals[j].0 * normals[k].1;
        let cos_a = normals[k].0 * normals[j].0 + normals[j].1 * normals[k].1;
        let mut done = false;
        if (sin_a * delta).abs() < 1.0 {
            if cos_a > 0.0 {
                out.push(at(src[j], normals[k]));
                done = true;
            }
        } else {
            sin_a = sin_a.clamp(-1.0, 1.0);
        }
        if !done {
            if sin_a * delta < 0.0 {
                out.push(at(src[j], normals[k]));
                out.push((src[j].0 as f32, src[j].1 as f32));
                out.push(at(src[j], normals[j]));
            } else {
                let turn = sin_a.atan2(cos_a);
                let count = (clipper_round(steps_per_rad * turn.abs()) as i64).max(1);
                let (mut x, mut y) = normals[k];
                for _ in 0..count {
                    out.push(at(src[j], (x, y)));
                    (x, y) = (x * m_cos - m_sin * y, x * m_sin + y * m_cos);
                }
                out.push(at(src[j], normals[j]));
            }
        }
        k = j;
    }
    out
}

/// OpenCV's 8-connected line between two whole-pixel points, drawn from the
/// left one to the right one, onto a `w` x `h` mask.
fn draw_line(mask: &mut [bool], w: i64, h: i64, p: (i64, i64), q: (i64, i64)) {
    let ((mut x, mut y), (x2, y2)) = if q.0 < p.0 { (q, p) } else { (p, q) };
    let (dx, dy) = (x2 - x, y2 - y);
    let sy = if dy < 0 { -1 } else { 1 };
    let dy = dy.abs();
    let steep = dy > dx;
    let (a, b) = if steep { (dy, dx) } else { (dx, dy) };
    let mut err = a - 2 * b;
    for _ in 0..=a {
        if x >= 0 && x < w && y >= 0 && y < h {
            mask[(y * w + x) as usize] = true;
        }
        let minor = err < 0;
        err += -2 * b + if minor { 2 * a } else { 0 };
        if steep {
            y += sy;
            x += minor as i64;
        } else {
            x += 1;
            if minor {
                y += sy;
            }
        }
    }
}

/// `cv2.fillPoly` for one quadrilateral with whole-pixel corners, onto a `w` x `h`
/// mask: its outline, plus on each row the pixels from the left edge (rounded
/// up) to the right edge (rounded down). Edge positions are kept in 16.16
/// fixed point and stepped per row, as OpenCV does. Checked against OpenCV
/// 5.0.0 on random quadrilaterals (identical masks).
pub fn fill_quad(mask: &mut [bool], w: usize, h: usize, pts: &[(i64, i64); 4]) {
    const SHIFT: u32 = 16;
    let (wi, hi) = (w as i64, h as i64);
    let mut edges: Vec<(i64, i64, i64, i64)> = Vec::with_capacity(4); // y0, y1, x at y0, dx per row
    for i in 0..4 {
        let (p0, p1) = (pts[(i + 3) % 4], pts[i]);
        draw_line(mask, wi, hi, p0, p1);
        if p0.1 == p1.1 {
            continue;
        }
        let dx = ((p1.0 - p0.0) << SHIFT) / (p1.1 - p0.1); // truncates toward zero, as in C
        edges.push(if p0.1 < p1.1 { (p0.1, p1.1, p0.0 << SHIFT, dx) } else { (p1.1, p0.1, p1.0 << SHIFT, dx) });
    }
    if edges.len() < 2 {
        return;
    }
    let y_min = edges.iter().map(|e| e.0).min().unwrap_or(0);
    let y_max = edges.iter().map(|e| e.1).max().unwrap_or(0).min(hi);
    for y in y_min.max(0)..y_max {
        let mut xs: Vec<i64> = edges.iter().filter(|e| e.0 <= y && y < e.1).map(|e| e.2 + (y - e.0) * e.3).collect();
        xs.sort_unstable();
        for pair in xs.chunks_exact(2) {
            let (a, b) = ((pair[0] + (1 << SHIFT) - 1) >> SHIFT, pair[1] >> SHIFT);
            for x in a.max(0)..=b.min(wi - 1) {
                mask[(y * wi + x) as usize] = true;
            }
        }
    }
}

/// The reference's `box_score_fast`: the mean of `map` (`w` x `h`) over the
/// pixels `cv2.fillPoly` fills for the quadrilateral `quad`, whose corners are
/// truncated to whole pixels first.
pub fn mean_inside(map: &[f32], w: usize, h: usize, quad: &[Pt; 4]) -> f32 {
    let clampi = |v: f32, hi: usize| (v.max(0.0) as usize).min(hi);
    let x0 = clampi(quad.iter().map(|p| p.0).fold(f32::MAX, f32::min).floor(), w - 1);
    let x1 = clampi(quad.iter().map(|p| p.0).fold(f32::MIN, f32::max).ceil(), w - 1);
    let y0 = clampi(quad.iter().map(|p| p.1).fold(f32::MAX, f32::min).floor(), h - 1);
    let y1 = clampi(quad.iter().map(|p| p.1).fold(f32::MIN, f32::max).ceil(), h - 1);
    let (mw, mh) = (x1 - x0 + 1, y1 - y0 + 1);
    let pts = quad.map(|p| ((p.0 - x0 as f32) as i64, (p.1 - y0 as f32) as i64));
    let mut mask = vec![false; mw * mh];
    fill_quad(&mut mask, mw, mh, &pts);
    let (mut sum, mut n) = (0.0f64, 0usize);
    for y in 0..mh {
        for x in 0..mw {
            if mask[y * mw + x] {
                sum += map[(y0 + y) * w + x0 + x] as f64;
                n += 1;
            }
        }
    }
    if n == 0 {
        0.0
    } else {
        (sum / n as f64) as f32
    }
}

/// Solve the 8 unknowns of the projective map taking each `from[i]` to `to[i]`.
fn homography(from: &[Pt; 4], to: &[Pt; 4]) -> Option<[f64; 9]> {
    let mut m = [[0.0f64; 9]; 8];
    for i in 0..4 {
        let (x, y) = (from[i].0 as f64, from[i].1 as f64);
        let (u, v) = (to[i].0 as f64, to[i].1 as f64);
        m[2 * i] = [x, y, 1.0, 0.0, 0.0, 0.0, -x * u, -y * u, u];
        m[2 * i + 1] = [0.0, 0.0, 0.0, x, y, 1.0, -x * v, -y * v, v];
    }
    for col in 0..8 {
        let pivot = (col..8).max_by(|&a, &b| m[a][col].abs().total_cmp(&m[b][col].abs()))?;
        if m[pivot][col].abs() < 1e-12 {
            return None;
        }
        m.swap(col, pivot);
        let pivot_row = m[col];
        for (row, values) in m.iter_mut().enumerate() {
            if row != col {
                let f = values[col] / pivot_row[col];
                for (v, p) in values[col..].iter_mut().zip(&pivot_row[col..]) {
                    *v -= f * p;
                }
            }
        }
    }
    let mut hgr = [0.0f64; 9];
    for i in 0..8 {
        hgr[i] = m[i][8] / m[i][i];
    }
    hgr[8] = 1.0;
    Some(hgr)
}

/// Bicubic weights as OpenCV computes them (A = -0.75).
fn cubic(t: f32) -> [f32; 4] {
    const A: f32 = -0.75;
    let w0 = ((A * (t + 1.0) - 5.0 * A) * (t + 1.0) + 8.0 * A) * (t + 1.0) - 4.0 * A;
    let w1 = ((A + 2.0) * t - (A + 3.0)) * t * t + 1.0;
    let w2 = ((A + 2.0) * (1.0 - t) - (A + 3.0)) * (1.0 - t) * (1.0 - t) + 1.0;
    [w0, w1, w2, 1.0 - w0 - w1 - w2]
}

/// The reference's `get_rotate_crop_image`: cut the text box `quad` (top-left,
/// top-right, bottom-right, bottom-left) out of `img` and straighten it, with
/// bicubic sampling and edge pixels repeated outside the image. A crop at least
/// 1.5 times as tall as wide is turned a quarter turn, as vertical text.
pub fn crop_quad(img: &Bgr, quad: &[Pt; 4]) -> Option<Bgr> {
    let w = dist(quad[0], quad[1]).max(dist(quad[2], quad[3])) as usize;
    let h = dist(quad[0], quad[3]).max(dist(quad[1], quad[2])) as usize;
    if w == 0 || h == 0 {
        return None;
    }
    let std = [(0.0, 0.0), (w as f32, 0.0), (w as f32, h as f32), (0.0, h as f32)];
    let m = homography(&std, quad)?;
    let mut out = Bgr::new(w, h);
    let (max_x, max_y) = (img.w as i64 - 1, img.h as i64 - 1);
    for y in 0..h {
        for x in 0..w {
            let (fx, fy) = (x as f64, y as f64);
            let d = m[6] * fx + m[7] * fy + m[8];
            let d = if d == 0.0 { 1.0 } else { d };
            // OpenCV keeps source positions to 1/32 of a pixel.
            let sx = (((m[0] * fx + m[1] * fy + m[2]) / d) * 32.0).round() as i64;
            let sy = (((m[3] * fx + m[4] * fy + m[5]) / d) * 32.0).round() as i64;
            let (ix, iy) = (sx >> 5, sy >> 5);
            let (wx, wy) = (cubic((sx & 31) as f32 / 32.0), cubic((sy & 31) as f32 / 32.0));
            let mut acc = [0.0f32; 3];
            for (j, wyj) in wy.iter().enumerate() {
                let yy = (iy - 1 + j as i64).clamp(0, max_y) as usize;
                for (i, wxi) in wx.iter().enumerate() {
                    let xx = (ix - 1 + i as i64).clamp(0, max_x) as usize;
                    let p = img.at(xx, yy);
                    let wgt = wyj * wxi;
                    for k in 0..3 {
                        acc[k] += p[k] as f32 * wgt;
                    }
                }
            }
            out.put(x, y, [0, 1, 2].map(|k| acc[k].round().clamp(0.0, 255.0) as u8));
        }
    }
    Some(if h as f32 / w as f32 >= 1.5 { out.rot90() } else { out })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_area_rect_of_an_upright_block_is_its_bounding_box() {
        let pts: Vec<Pt> = [(10, 5), (40, 5), (40, 15), (10, 15), (25, 10)].iter().map(|&(x, y)| (x as f32, y as f32)).collect();
        let r = min_area_rect(&pts);
        assert_eq!((r.along.max(r.across), r.short_side()), (30.0, 10.0));
        assert_eq!(order_corners(r.corners()), [(10.0, 5.0), (40.0, 5.0), (40.0, 15.0), (10.0, 15.0)]);
    }

    #[test]
    fn min_area_rect_follows_a_tilted_block() {
        // A 40 x 10 block turned 30 degrees: an upright box around it would be far larger.
        let (c, s) = (30f32.to_radians().cos(), 30f32.to_radians().sin());
        let pts: Vec<Pt> = [(0.0, 0.0), (40.0, 0.0), (40.0, 10.0), (0.0, 10.0)].iter().map(|&(x, y): &(f32, f32)| (x * c - y * s + 50.0, x * s + y * c + 50.0)).collect();
        let r = min_area_rect(&pts);
        assert!((r.along.max(r.across) - 40.0).abs() < 1e-3 && (r.short_side() - 10.0).abs() < 1e-3, "{r:?}");
    }

    #[test]
    fn growing_a_box_rounds_to_whole_pixels_as_the_reference_does() {
        // Expected rectangles from pyclipper + cv2.minAreaRect for the same corners and distances.
        let grown = |corners: [Pt; 4], d: f64| order_corners(min_area_rect(&offset_polygon(&corners, d)).corners());
        assert_eq!(
            grown([(10.0, 20.0), (110.0, 20.0), (110.0, 31.0), (10.0, 31.0)], 7.927927927927928),
            [(2.0, 12.0), (118.0, 12.0), (118.0, 39.0), (2.0, 39.0)]
        );
        // Corners are truncated first: 10.9 counts as 10.
        assert_eq!(
            grown([(10.9, 20.9), (60.2, 20.9), (60.2, 28.4), (10.9, 28.4)], 5.2),
            [(5.0, 15.0), (65.0, 15.0), (65.0, 33.0), (5.0, 33.0)]
        );
        assert!(offset_polygon(&[(1.0, 1.0), (1.2, 1.0), (1.2, 1.3), (1.0, 1.3)], 2.0).is_empty(), "a box inside one pixel collapses");
    }

    #[test]
    fn fill_quad_fills_what_opencv_fills() {
        // Expected masks from cv2.fillPoly (OpenCV 5.0.0) for the same corners.
        let filled = |pts: [(i64, i64); 4], w: usize, h: usize| {
            let mut m = vec![false; w * h];
            fill_quad(&mut m, w, h, &pts);
            m.chunks(w).map(|r| r.iter().map(|&v| if v { '#' } else { '.' }).collect::<String>()).collect::<Vec<_>>()
        };
        assert_eq!(filled([(1, 1), (6, 1), (6, 3), (1, 3)], 8, 5), ["........", ".######.", ".######.", ".######.", "........"]);
        assert_eq!(
            filled([(1, 3), (9, 0), (10, 2), (2, 5)], 12, 6),
            ["........##..", "......####..", "...########.", ".########...", ".######.....", "..##........"]
        );
    }

    #[test]
    fn components_are_eight_connected() {
        #[rustfmt::skip]
        let m = [
            1, 1, 0, 0, 0,
            0, 0, 1, 0, 1,
            0, 0, 0, 0, 1,
        ].map(|v| v == 1);
        let comps = components(&m, 5, 3);
        assert_eq!(comps.len(), 2);
        assert_eq!(comps[0], vec![(0, 0), (1, 0), (2, 1)]);
        assert_eq!(comps[1], vec![(4, 1), (4, 2)]);
    }

    #[test]
    fn an_upright_crop_copies_the_pixels() {
        let mut img = Bgr::new(8, 6);
        for y in 0..6 {
            for x in 0..8 {
                img.put(x, y, [(x * 10) as u8, (y * 10) as u8, 7]);
            }
        }
        let crop = crop_quad(&img, &[(2.0, 1.0), (6.0, 1.0), (6.0, 4.0), (2.0, 4.0)]).unwrap();
        assert_eq!((crop.w, crop.h), (4, 3));
        assert_eq!(crop.at(0, 0), img.at(2, 1));
        assert_eq!(crop.at(3, 2), img.at(5, 3));
    }

    #[test]
    fn resize_keeps_a_flat_image_flat_and_quarter_turns_compose() {
        let mut img = Bgr::new(5, 3);
        img.px.fill(200);
        let r = img.resize(13, 7);
        assert_eq!((r.w, r.h), (13, 7));
        assert!(r.px.iter().all(|&v| v == 200));
        img.put(4, 0, [1, 2, 3]);
        assert_eq!(img.rot90().at(0, 0), [1, 2, 3], "the top-right pixel moves to the top-left");
        assert_eq!(img.rot180().at(0, 2), [1, 2, 3]);
    }

    #[test]
    fn decoding_refuses_what_it_cannot_read_whole() {
        assert!(matches!(decode(b"not an image"), Err(OcrError::Unsupported(_))));
    }
}
