//! `belay model pull`: fetch a belay-1 bundle into Belay's model folder (plan 4.4).
//!
//! Trust: the bundle's `manifest.json` must hash to a pinned SHA-256 (a release compiled into
//! the binary, [`PINNED`], or one given on the command line), and every file it lists must hash
//! to the value in it. Nothing is trusted from the host: a wrong manifest, a wrong or missing
//! file, or an unsafe file name stops the pull before anything is installed. The bundle is
//! assembled in a temporary folder next to the destination and moved into place only when
//! complete, so an existing install is never left half-replaced. The runtime checks the same
//! manifest hashes again at every load (`ModelClassifier::load`).
//!
//! Source: an `https://` base URL (`<base>/manifest.json`, `<base>/<file>`; plain `http://` only
//! for localhost) or a local folder. `BELAY_MODEL_TOKEN`, when set, authenticates to a
//! private registry: as `PRIVATE-TOKEN` for a GitLab API URL, else `Authorization: Bearer`,
//! or the header named by `BELAY_MODEL_TOKEN_HEADER`. It goes only to the first host (redirects
//! to object storage are followed without it) and is never printed.

use std::io::Write;
use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Released bundles: (name, SHA-256 of its `manifest.json`, where it is published). Any other
/// bundle needs `--sha256`.
pub const PINNED: &[(&str, &str, &str)] = &[
    // belay-1 0.2.0-rc1 (2026-11-30): fp32 ONNX, rules on, INJECTION.PROMPT off. Apache-2.0,
    // published as release assets of SECBLOK/belay_model.
    (
        "belay-1",
        "fe553020652513941fcfeb85abe066bfca25dda0c9bf58cf76d161134ac8d02c",
        "https://github.com/SECBLOK/belay_model/releases/download/v0.2.0-rc1",
    ),
];

/// Where the pinned release named `name` is published, if there is one.
pub fn pinned_url(name: &str) -> Option<&'static str> {
    PINNED.iter().find(|(n, _, _)| *n == name).map(|(_, _, url)| *url)
}

/// Files the runtime needs in every bundle.
const REQUIRED: &[&str] = &["calibration.json", "labels.json", "tokenizer.json"];
const MAX_FILES: usize = 32;
const MAX_FILE_BYTES: u64 = 4 << 30;
const MAX_MANIFEST_BYTES: usize = 1 << 20;

#[derive(Debug, Clone)]
pub enum Source {
    Dir(PathBuf),
    Url(String),
}

impl Source {
    /// A URL (`https://…`, or `http://` to localhost) or a local folder.
    pub fn parse(s: &str) -> Result<Source, String> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix("http://") {
            let host = rest.split(['/', ':']).next().unwrap_or("");
            if !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
                return Err(format!("{s}: plain http is only allowed for localhost; use https"));
            }
            return Ok(Source::Url(s.trim_end_matches('/').to_string()));
        }
        if s.starts_with("https://") {
            return Ok(Source::Url(s.trim_end_matches('/').to_string()));
        }
        if s.contains("://") {
            return Err(format!("{s}: unsupported scheme (https or a local folder)"));
        }
        Ok(Source::Dir(PathBuf::from(s)))
    }
}

#[derive(Deserialize)]
struct Manifest {
    files: std::collections::BTreeMap<String, String>,
}

#[derive(Debug)]
pub struct Pulled {
    pub dir: PathBuf,
    pub manifest_sha256: String,
    pub files: usize,
    pub bytes: u64,
}

/// The manifest hash to require for `name`: `explicit` if given, else the pinned release.
pub fn expected_manifest(name: &str, explicit: Option<&str>) -> Result<String, String> {
    if let Some(h) = explicit {
        let h = h.trim().to_ascii_lowercase();
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("--sha256 must be 64 hex characters (the SHA-256 of the bundle's manifest.json)".into());
        }
        return Ok(h);
    }
    PINNED
        .iter()
        .find(|(n, _, _)| *n == name)
        .map(|(_, h, _)| h.to_string())
        .ok_or_else(|| format!("no pinned release named {name}: pass --sha256 <SHA-256 of its manifest.json>"))
}

/// A bundle file name: one plain path component, no hidden files, no separators.
fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && !n.starts_with('.')
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn local_host(u: &reqwest::Url) -> bool {
    matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]" | "::1"))
}

/// Attach the token. `BELAY_MODEL_TOKEN_HEADER` names the header (e.g. `Deploy-Token`); by
/// default a GitLab API URL (`/api/v4/`) gets `PRIVATE-TOKEN` (personal, project or group access
/// token, as GitLab's package registry documents), anything else `Authorization: Bearer`.
fn with_token(req: reqwest::RequestBuilder, url: &reqwest::Url, token: &str) -> reqwest::RequestBuilder {
    match std::env::var("BELAY_MODEL_TOKEN_HEADER").ok().filter(|h| !h.trim().is_empty()) {
        Some(h) if h.eq_ignore_ascii_case("authorization") => req.bearer_auth(token),
        Some(h) => req.header(h.trim(), token),
        None if url.path().contains("/api/v4/") => req.header("PRIVATE-TOKEN", token),
        None => req.bearer_auth(token),
    }
}

/// GET `url`, following up to 5 redirects by hand. The token goes only to the URL's own origin:
/// GitLab answers a package download with a redirect to object storage, and a custom header
/// such as `PRIVATE-TOKEN` would otherwise be sent there too. Redirects must stay on https
/// (plain http only between localhost addresses, for tests).
async fn get(client: &reqwest::Client, url: &str, token: Option<&str>) -> Result<reqwest::Response, String> {
    let first = reqwest::Url::parse(url).map_err(|e| format!("{url}: {e}"))?;
    let mut u = first.clone();
    for _ in 0..=5 {
        let mut req = client.get(u.clone());
        if let Some(t) = token {
            if u.origin() == first.origin() {
                req = with_token(req, &first, t);
            }
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_redirection() {
            return Ok(resp);
        }
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| format!("HTTP {} without a Location", resp.status()))?;
        let next = u.join(loc).map_err(|e| format!("redirect to {loc}: {e}"))?;
        if next.scheme() != "https" && !(next.scheme() == "http" && local_host(&next)) {
            return Err(format!("refusing a redirect to {}://{}", next.scheme(), next.host_str().unwrap_or("?")));
        }
        u = next;
    }
    Err("too many redirects".into())
}

/// Pull `name` from `src` into `root/<name>`, requiring `manifest_sha256`.
pub async fn pull(src: &Source, name: &str, root: &Path, manifest_sha256: &str) -> Result<Pulled, String> {
    if !safe_name(name) {
        return Err(format!("{name}: not a valid model name"));
    }
    // redirects are followed by hand in `get`, so the token never leaves the first host
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("HTTP client: {e}"))?;
    let token = std::env::var("BELAY_MODEL_TOKEN").ok().filter(|t| !t.is_empty());
    let token = token.as_deref();

    // 1. manifest: must hash to the pin before anything in it is believed
    let manifest_raw = match src {
        Source::Dir(d) => std::fs::read(d.join("manifest.json")).map_err(|e| format!("{}: {e}", d.join("manifest.json").display()))?,
        Source::Url(base) => {
            let resp = get(&client, &format!("{base}/manifest.json"), token).await.map_err(|e| format!("manifest.json: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("manifest.json: HTTP {}", resp.status()));
            }
            let b = resp.bytes().await.map_err(|e| format!("manifest.json: {e}"))?;
            b.to_vec()
        }
    };
    if manifest_raw.len() > MAX_MANIFEST_BYTES {
        return Err("manifest.json is too large".into());
    }
    let got = hex(&Sha256::digest(&manifest_raw));
    if got != manifest_sha256 {
        return Err(format!("manifest.json SHA-256 is {got}, expected {manifest_sha256}: refusing this bundle"));
    }
    let manifest: Manifest = serde_json::from_slice(&manifest_raw).map_err(|e| format!("manifest.json: {e}"))?;
    if manifest.files.is_empty() || manifest.files.len() > MAX_FILES {
        return Err(format!("manifest.json lists {} files", manifest.files.len()));
    }
    for (f, h) in &manifest.files {
        if !safe_name(f) || f == "manifest.json" {
            return Err(format!("manifest.json lists an unsafe file name: {f:?}"));
        }
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("manifest.json: bad SHA-256 for {f}"));
        }
    }
    for r in REQUIRED {
        if !manifest.files.contains_key(*r) {
            return Err(format!("manifest.json does not list {r}"));
        }
    }
    if !manifest.files.contains_key("model.onnx") && !manifest.files.contains_key("model.w8.onnx") {
        return Err("manifest.json lists no model.onnx or model.w8.onnx".into());
    }

    // 2. files into a temporary folder next to the destination
    std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let dest = root.join(name);
    let tmp = root.join(format!(".{name}.partial-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let result = async {
        let mut bytes = 0u64;
        for (f, want) in &manifest.files {
            let mut out = std::fs::File::create(tmp.join(f)).map_err(|e| format!("{f}: {e}"))?;
            let mut h = Sha256::new();
            let mut n = 0u64;
            let mut put = |chunk: &[u8]| -> Result<(), String> {
                n += chunk.len() as u64;
                if n > MAX_FILE_BYTES {
                    return Err(format!("{f}: larger than {MAX_FILE_BYTES} bytes"));
                }
                h.update(chunk);
                out.write_all(chunk).map_err(|e| format!("{f}: {e}"))
            };
            match src {
                Source::Dir(d) => {
                    let mut r = std::fs::File::open(d.join(f)).map_err(|e| format!("{f}: {e}"))?;
                    let mut buf = vec![0u8; 1 << 20];
                    loop {
                        let k = std::io::Read::read(&mut r, &mut buf).map_err(|e| format!("{f}: {e}"))?;
                        if k == 0 {
                            break;
                        }
                        put(&buf[..k])?;
                    }
                }
                Source::Url(base) => {
                    let resp = get(&client, &format!("{base}/{f}"), token).await.map_err(|e| format!("{f}: {e}"))?;
                    if !resp.status().is_success() {
                        return Err(format!("{f}: HTTP {}", resp.status()));
                    }
                    let mut s = resp.bytes_stream();
                    while let Some(c) = s.next().await {
                        put(&c.map_err(|e| format!("{f}: {e}"))?)?;
                    }
                }
            }
            let got = hex(&h.finalize());
            if &got != want {
                return Err(format!("{f}: SHA-256 {got} does not match the manifest ({want}): refusing this bundle"));
            }
            out.sync_all().map_err(|e| format!("{f}: {e}"))?;
            bytes += n;
        }
        std::fs::write(tmp.join("manifest.json"), &manifest_raw).map_err(|e| format!("manifest.json: {e}"))?;
        Ok::<u64, String>(bytes)
    }
    .await;
    let bytes = match result {
        Ok(b) => b,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };

    // 3. swap in: the old install moves aside first and is removed only after the new one is in place
    let old = root.join(format!(".{name}.old-{}", std::process::id()));
    if dest.exists() {
        std::fs::rename(&dest, &old).map_err(|e| {
            let _ = std::fs::remove_dir_all(&tmp);
            format!("moving the current {} aside: {e} (is the router running?)", dest.display())
        })?;
    }
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        if old.exists() {
            let _ = std::fs::rename(&old, &dest);
        }
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(format!("installing into {}: {e}", dest.display()));
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(Pulled { dir: dest, manifest_sha256: manifest_sha256.to_string(), files: manifest.files.len(), bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake bundle (not a model): the required files and a small `model.onnx`.
    fn bundle(dir: &Path) -> String {
        std::fs::create_dir_all(dir).unwrap();
        let mut files = std::collections::BTreeMap::new();
        for (f, body) in [
            ("calibration.json", "{}"),
            ("labels.json", "{\"tags\":[]}"),
            ("tokenizer.json", "{}"),
            ("model.onnx", "not really onnx"),
        ] {
            std::fs::write(dir.join(f), body).unwrap();
            files.insert(f.to_string(), hex(&Sha256::digest(body.as_bytes())));
        }
        let m = serde_json::to_vec_pretty(&serde_json::json!({"model": "belay-1", "files": files})).unwrap();
        std::fs::write(dir.join("manifest.json"), &m).unwrap();
        hex(&Sha256::digest(&m))
    }

    #[tokio::test]
    async fn pulls_a_verified_bundle_and_replaces_an_old_install() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        let pin = bundle(&src);
        let root = t.path().join("models");
        std::fs::create_dir_all(root.join("belay-1")).unwrap();
        std::fs::write(root.join("belay-1").join("stale.txt"), "old").unwrap();
        let p = pull(&Source::Dir(src.clone()), "belay-1", &root, &pin).await.unwrap();
        assert_eq!(p.files, 4);
        assert_eq!(std::fs::read(root.join("belay-1/model.onnx")).unwrap(), b"not really onnx");
        assert_eq!(std::fs::read(root.join("belay-1/manifest.json")).unwrap(), std::fs::read(src.join("manifest.json")).unwrap());
        assert!(!root.join("belay-1/stale.txt").exists(), "old install replaced as a whole");
        let left: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("belay-1")], "no temporary folders left");
    }

    #[tokio::test]
    async fn a_manifest_that_is_not_the_pinned_one_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        bundle(&src);
        let err = pull(&Source::Dir(src), "belay-1", &t.path().join("m"), &"0".repeat(64)).await.unwrap_err();
        assert!(err.contains("refusing"), "{err}");
        assert!(!t.path().join("m/belay-1").exists());
    }

    #[tokio::test]
    async fn a_corrupted_file_is_refused_and_the_current_install_kept() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        let pin = bundle(&src);
        let root = t.path().join("models");
        pull(&Source::Dir(src.clone()), "belay-1", &root, &pin).await.unwrap();
        std::fs::write(src.join("model.onnx"), "tampered weights").unwrap();
        let err = pull(&Source::Dir(src), "belay-1", &root, &pin).await.unwrap_err();
        assert!(err.contains("model.onnx") && err.contains("does not match"), "{err}");
        assert_eq!(std::fs::read(root.join("belay-1/model.onnx")).unwrap(), b"not really onnx", "current install untouched");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1, "temporary folder removed");
    }

    #[tokio::test]
    async fn unsafe_file_names_in_the_manifest_are_refused() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        for bad in ["../evil.onnx", "sub/model.onnx", ".hidden", "a\\b"] {
            let m = serde_json::to_vec(&serde_json::json!({"files": {bad: "0".repeat(64), "calibration.json": "0".repeat(64)}})).unwrap();
            std::fs::write(src.join("manifest.json"), &m).unwrap();
            let err = pull(&Source::Dir(src.clone()), "belay-1", &t.path().join("m"), &hex(&Sha256::digest(&m))).await.unwrap_err();
            assert!(err.contains("unsafe file name"), "{bad}: {err}");
        }
    }

    /// Over http, in one test because both cases set `BELAY_MODEL_TOKEN`:
    /// 1. a plain host gets `Authorization: Bearer`;
    /// 2. a GitLab-style API path gets `PRIVATE-TOKEN`, and its redirect to another origin
    ///    (object storage) is followed without the token.
    #[tokio::test]
    async fn pulls_over_http_with_the_token_only_on_the_first_host() {
        use axum::{
            extract::Path as AxPath,
            http::{HeaderMap, StatusCode},
            response::Redirect,
            routing::get,
            Router,
        };
        use std::sync::{Arc, Mutex};
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        let pin = bundle(&src);

        // storage: serves the files and records any credential it is sent
        let leaked: Arc<Mutex<Vec<String>>> = Arc::default();
        let (d, seen) = (src.clone(), leaked.clone());
        let storage = Router::new().route(
            "/blob/:f",
            get(move |AxPath(f): AxPath<String>, h: HeaderMap| {
                let (d, seen) = (d.clone(), seen.clone());
                async move {
                    for k in ["authorization", "private-token"] {
                        if h.contains_key(k) {
                            seen.lock().unwrap().push(k.to_string());
                        }
                    }
                    std::fs::read(d.join(f)).map_err(|_| StatusCode::NOT_FOUND)
                }
            }),
        );
        let sl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sport = sl.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(sl, storage).await.unwrap() });

        // registry: a GitLab-style API path that checks PRIVATE-TOKEN and redirects, and a plain
        // path that checks a bearer token and serves directly
        let d = src.clone();
        let registry = Router::new()
            .route(
                "/api/v4/pkg/:f",
                get(move |AxPath(f): AxPath<String>, h: HeaderMap| async move {
                    if h.get("private-token").and_then(|v| v.to_str().ok()) != Some("test-token") {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    Ok(Redirect::temporary(&format!("http://localhost:{sport}/blob/{f}")))
                }),
            )
            .route(
                "/b/:f",
                get(move |AxPath(f): AxPath<String>, h: HeaderMap| {
                    let d = d.clone();
                    async move {
                        if h.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer test-token") {
                            return Err(StatusCode::UNAUTHORIZED);
                        }
                        std::fs::read(d.join(f)).map_err(|_| StatusCode::NOT_FOUND)
                    }
                }),
            );
        let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rport = rl.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(rl, registry).await.unwrap() });

        std::env::set_var("BELAY_MODEL_TOKEN", "test-token");
        let plain = pull(&Source::parse(&format!("http://127.0.0.1:{rport}/b/")).unwrap(), "belay-1", &t.path().join("m1"), &pin).await;
        let gitlab =
            pull(&Source::parse(&format!("http://127.0.0.1:{rport}/api/v4/pkg")).unwrap(), "belay-1", &t.path().join("m2"), &pin).await;
        std::env::remove_var("BELAY_MODEL_TOKEN");
        assert_eq!(plain.unwrap().files, 4);
        assert_eq!(gitlab.unwrap().files, 4);
        assert!(leaked.lock().unwrap().is_empty(), "token sent to the storage host: {:?}", leaked.lock().unwrap());
    }

    #[test]
    fn sources_and_pins_parse_strictly() {
        assert!(matches!(Source::parse("https://example.com/m/").unwrap(), Source::Url(u) if u == "https://example.com/m"));
        assert!(Source::parse("http://example.com/m").is_err());
        assert!(Source::parse("http://localhost:8080/m").is_ok());
        assert!(Source::parse("ftp://x/y").is_err());
        assert!(matches!(Source::parse("D:/bundles/belay-1").unwrap(), Source::Dir(_)));
        assert!(expected_manifest("belay-1", Some("abc")).is_err());
        assert_eq!(expected_manifest("x", Some(&"A".repeat(64))).unwrap(), "a".repeat(64));
        assert!(expected_manifest("not-released", None).unwrap_err().contains("--sha256"));
        let pinned = expected_manifest("belay-1", None).unwrap();
        assert!(pinned.len() == 64 && pinned.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        let url = pinned_url("belay-1").unwrap();
        assert!(matches!(Source::parse(url).unwrap(), Source::Url(_)), "{url}");
        assert_eq!(pinned_url("not-released"), None);
    }
}
