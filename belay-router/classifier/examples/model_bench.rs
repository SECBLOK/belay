//! belay-1 latency on this machine, through the real runtime path (`ModelClassifier::analyze`):
//! tokenization, 2,048-token chunks, ONNX Runtime, verdict. For sizing a target machine, e.g. a
//! laptop's GPU through DirectML. Made-up log text only; nothing is read from the machine.
//!
//!   model_bench [bundle_dir] [model_file] [device ...]
//!
//! `bundle_dir` defaults to the executable's folder, `model_file` to `model.onnx`, devices to
//! `cpu directml`. ONNX Runtime comes from the bundle folder (a DirectML build covers both) or
//! `ORT_DYLIB_PATH`. Results are printed and appended to `bench_results.txt` in the bundle folder.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Instant;

use belay_classifier::model::{Device, ModelClassifier};

const LINES: &[&str] = &[
    "2026-11-26T08:00:{s:02}Z INFO  worker[{w}] processed batch {n} in {ms} ms (queue={q})",
    "2026-11-26T08:00:{s:02}Z DEBUG http GET /api/v2/items?page={q}&limit=50 -> 200 ({ms} ms)",
    "  at com.example.orders.OrderService.reconcile(OrderService.java:{n})",
    "src/report/table.rs:{n}:{q}: warning: unused variable `row_{w}`",
    "test cases::parse_{w}_{q} ... ok",
    "{n} files changed, {q} insertions(+), {w} deletions(-)",
    "Step {w}/{q} : RUN npm ci --no-audit --prefer-offline",
    "| {n} | widget-{w} | {q} | in stock | {ms} |",
];

/// About `approx_tokens` tokens of ordinary tool output (deterministic).
fn synthetic(approx_tokens: usize) -> String {
    let mut s = String::new();
    let mut i = 0usize;
    while s.len() < approx_tokens * 3 {
        let t = LINES[i % LINES.len()]
            .replace("{s:02}", &format!("{:02}", i % 60))
            .replace("{w}", &(i % 8).to_string())
            .replace("{n}", &(1000 + (i * 37) % 9000).to_string())
            .replace("{q}", &((i * 7) % 64).to_string())
            .replace("{ms}", &(3 + (i * 13) % 400).to_string());
        s.push_str(&t);
        s.push('\n');
        i += 1;
    }
    s
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

/// Print `out` and append it to `bench_results.txt` in `dir`.
fn flush(out: &mut String, dir: &std::path::Path) {
    print!("{out}");
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("bench_results.txt"))
        .and_then(|mut f| std::io::Write::write_all(&mut f, out.as_bytes()));
    out.clear();
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from)).unwrap_or_default();
    let dir = args.first().map(PathBuf::from).unwrap_or(exe_dir);
    let file = args.get(1).cloned().unwrap_or_else(|| "model.onnx".into());
    let devices: Vec<String> = if args.len() > 2 { args[2..].to_vec() } else { vec!["cpu".into(), "directml".into()] };

    let mut out = String::new();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0);
    writeln!(out, "belay-1 model_bench | {} | {} logical CPUs | {}", std::env::consts::ARCH, threads, file).unwrap();
    // (label, approx tokens, repetitions)
    let docs = [("short  ~200 tok", 200, 10), ("1 chunk ~1.9k tok", 1900, 5), ("long   ~8k tok", 8000, 3)];
    for dev in &devices {
        let Some(device) = Device::parse(dev) else {
            writeln!(out, "\n{dev}: unknown device (cpu, directml[:N], cuda[:N], auto)").unwrap();
            flush(&mut out, &dir);
            continue;
        };
        let t0 = Instant::now();
        let m = match ModelClassifier::load_on(&dir, &file, device) {
            Ok(m) => m,
            Err(e) => {
                writeln!(out, "\n{dev}: did not load: {e}").unwrap();
                flush(&mut out, &dir);
                continue;
            }
        };
        writeln!(out, "\n{} (load {:.1} s)", m.device().label(), t0.elapsed().as_secs_f64()).unwrap();
        let warm = synthetic(1900);
        for _ in 0..2 {
            let _ = m.analyze(&warm, "tool_output", None, Some("Bash"));
        }
        for (label, tokens, reps) in docs {
            let text = synthetic(tokens);
            let mut ms = Vec::new();
            let mut chunks = 0;
            for _ in 0..reps {
                let t = Instant::now();
                match m.analyze(&text, "tool_output", None, Some("Bash")) {
                    Ok(a) => chunks = a.outputs.len(),
                    Err(e) => {
                        writeln!(out, "  {label}: failed: {e}").unwrap();
                        break;
                    }
                }
                ms.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            if ms.len() == reps {
                let (med, max) = (median(&mut ms), ms.iter().cloned().fold(0.0, f64::max));
                writeln!(out, "  {label}: {med:7.0} ms median, {max:7.0} ms max  ({chunks} chunk(s), {:.0} ms per chunk)",
                         med / chunks.max(1) as f64)
                .unwrap();
            }
        }
        flush(&mut out, &dir);
    }
    if !out.is_empty() {
        flush(&mut out, &dir);
    }
}
