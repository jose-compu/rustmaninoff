//! SARIF 2.1.0 rendering helpers (GitHub code scanning).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use rustmaninoff_engine::{Finding, Severity, Status};

use super::VERSION;

pub const SRCROOT_BASE_ID: &str = "%SRCROOT%";
pub const TOOL_INFORMATION_URI: &str = "https://github.com/jose-compu/rustmaninoff";
pub const DEFAULT_RULE_INFORMATION_URI: &str = "https://rustmaninoff.dev/";
pub const FINGERPRINT_KEY: &str = "rustmaninoffFingerprint/v1";

/// Scan root used to make artifact URIs repo-relative (`%SRCROOT%`).
#[derive(Clone, Debug, Default)]
pub struct SarifOptions<'a> {
    pub scan_root: Option<&'a Path>,
    /// Include baseline-suppressed findings with SARIF `external` suppressions.
    pub show_suppressed: bool,
}

pub fn render_sarif(findings: &[Finding], options: &SarifOptions<'_>) -> String {
    let mut reported: Vec<(&Finding, String)> = Vec::new();
    let mut dedup_keys: HashSet<(String, String, usize, String, u8, &'static str)> = HashSet::new();
    for finding in findings {
        let include = match finding.status {
            Status::Failed | Status::Skipped => true,
            Status::Suppressed => options.show_suppressed,
            Status::Passed | Status::Unknown => false,
        };
        if !include {
            continue;
        }
        let status_tag = match finding.status {
            Status::Failed => 0,
            Status::Skipped => 1,
            Status::Suppressed => 2,
            _ => 3,
        };
        let rel_uri = sarif_relative_uri(&finding.file, options.scan_root);
        let key = (
            finding.check_id.to_string(),
            rel_uri.clone(),
            finding.start_line.max(1),
            finding.resource_address.to_string(),
            status_tag,
            sarif_level(finding.severity),
        );
        if dedup_keys.insert(key) {
            reported.push((finding, rel_uri));
        }
    }

    let mut rules = Vec::new();
    let mut seen = Vec::new();
    for (finding, _) in &reported {
        if seen.contains(&finding.check_id) {
            continue;
        }
        seen.push(finding.check_id.clone());
        let help_uri = rule_information_uri(finding.guidelines.as_deref());
        let mut rule = serde_json::json!({
            "id": finding.check_id.as_ref(),
            "shortDescription": {"text": finding.check_name.as_ref()},
            "fullDescription": {"text": finding.check_name.as_ref()},
            "defaultConfiguration": {"level": sarif_level(finding.severity)},
            "helpUri": help_uri,
        });
        if let Some(guidelines) = finding.guidelines.as_deref() {
            if !guidelines.is_empty() {
                rule["help"] = serde_json::json!({"text": guidelines});
            }
        }
        rules.push(rule);
    }

    let mut occurrence_counts: HashMap<(String, String, String), usize> = HashMap::new();
    let results = reported
        .iter()
        .map(|(finding, rel_uri)| {
            let start_line = finding.start_line.max(1);
            let mut region = serde_json::json!({ "startLine": start_line });
            if finding.end_line > start_line {
                region["endLine"] = serde_json::json!(finding.end_line);
            }
            let fp_key = (
                finding.check_id.to_string(),
                rel_uri.clone(),
                finding.resource_address.to_string(),
            );
            let occurrence = {
                let entry = occurrence_counts.entry(fp_key).or_insert(0);
                let current = *entry;
                *entry += 1;
                current
            };
            let fingerprint = partial_fingerprint(
                &finding.check_id,
                rel_uri,
                &finding.resource_address,
                occurrence,
            );
            let mut result = serde_json::json!({
                "ruleId": finding.check_id.as_ref(),
                "level": sarif_level(finding.severity),
                "message": {"text": finding.check_name.as_ref()},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": sarif_artifact_location_from_uri(rel_uri, options.scan_root),
                        "region": region
                    }
                }],
                "partialFingerprints": {
                    FINGERPRINT_KEY: fingerprint
                },
            });
            if !sarif_message_is_redundant_resource(&finding.file, &finding.resource_address) {
                result["properties"] = serde_json::json!({
                    "resourceAddress": finding.resource_address.as_ref(),
                });
            }
            if matches!(finding.status, Status::Skipped | Status::Suppressed) {
                let kind = if finding.status == Status::Suppressed {
                    "external"
                } else {
                    "inSource"
                };
                let mut suppression = serde_json::json!({ "kind": kind });
                if let Some(reason) = finding.skip_reason.as_deref().filter(|r| !r.is_empty()) {
                    suppression["justification"] = serde_json::json!(reason);
                }
                result["suppressions"] = serde_json::json!([suppression]);
            }
            result
        })
        .collect::<Vec<_>>();
    let mut run = serde_json::json!({
        "tool": {
            "driver": {
                "name": "rustmaninoff",
                "version": VERSION,
                "informationUri": TOOL_INFORMATION_URI,
                "rules": rules,
            }
        },
        "results": results,
    });
    if let Some(bases) = original_uri_base_ids(options.scan_root) {
        if let Some(obj) = run.as_object_mut() {
            obj.insert("originalUriBaseIds".into(), bases);
        }
    }
    let value = serde_json::json!({
        "version": "2.1.0",
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "runs": [run],
    });
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

/// Stable, line-number-independent SHA-256 partial fingerprint for GitHub Code Scanning.
/// Uses rule id, repo-relative URI, resource address, and occurrence index so shifting
/// lines above a resource does not close and reopen alerts.
pub fn partial_fingerprint(
    check_id: &str,
    relative_uri: &str,
    resource_address: &str,
    occurrence: usize,
) -> String {
    let mut payload =
        Vec::with_capacity(check_id.len() + relative_uri.len() + resource_address.len() + 16);
    payload.extend_from_slice(check_id.as_bytes());
    payload.push(0);
    payload.extend_from_slice(relative_uri.as_bytes());
    payload.push(0);
    payload.extend_from_slice(resource_address.as_bytes());
    payload.push(0);
    payload.extend_from_slice(occurrence.to_string().as_bytes());
    let digest = sha256(&payload);
    let mut hex = String::with_capacity(32);
    for byte in &digest[..16] {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let vals = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(vals[i]);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

pub(crate) fn sarif_message_is_redundant_resource(file: &str, resource_address: &str) -> bool {
    let file_path = Path::new(file);
    let Some(file_name) = file_path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if resource_address == file_name {
        return true;
    }
    let stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    resource_address == format!("{stem}.{file_name}")
        || resource_address == format!("dockerfile.{file_name}")
}

pub fn rule_information_uri(guidelines: Option<&str>) -> String {
    let Some(text) = guidelines else {
        return DEFAULT_RULE_INFORMATION_URI.to_string();
    };
    for token in text.split_whitespace() {
        if token.starts_with("http://") || token.starts_with("https://") {
            return token.trim_end_matches(['.', ',', ';']).to_string();
        }
    }
    DEFAULT_RULE_INFORMATION_URI.to_string()
}

pub fn sarif_relative_uri(file: &str, scan_root: Option<&Path>) -> String {
    let normalized = normalize_slashes(file);
    if is_repo_relative(&normalized) {
        return strip_leading_slash(&normalized);
    }
    let path = Path::new(file);
    if let Some(root) = scan_root {
        if let Ok(relative) = relativize(path, root) {
            return strip_leading_slash(&normalize_slashes(&relative.to_string_lossy()));
        }
    }
    strip_leading_slash(&normalized)
}

fn sarif_artifact_location_from_uri(uri: &str, scan_root: Option<&Path>) -> serde_json::Value {
    if scan_root.is_some() && !uri.contains("..") {
        serde_json::json!({
            "uri": uri,
            "uriBaseId": SRCROOT_BASE_ID,
        })
    } else {
        serde_json::json!({ "uri": uri })
    }
}

fn original_uri_base_ids(scan_root: Option<&Path>) -> Option<serde_json::Value> {
    let root = scan_root?;
    let resolved = resolved_scan_root(root);
    let uri = path_to_file_uri(&resolved);
    Some(serde_json::json!({
        SRCROOT_BASE_ID: { "uri": uri }
    }))
}

fn resolved_scan_root(scan_root: &Path) -> PathBuf {
    if scan_root.is_file() {
        scan_root
            .parent()
            .map(|parent| {
                parent
                    .canonicalize()
                    .unwrap_or_else(|_| parent.to_path_buf())
            })
            .unwrap_or_else(|| {
                scan_root
                    .canonicalize()
                    .unwrap_or_else(|_| scan_root.to_path_buf())
            })
    } else {
        scan_root
            .canonicalize()
            .unwrap_or_else(|_| scan_root.to_path_buf())
    }
}

fn relativize(file: &Path, scan_root: &Path) -> Result<PathBuf, ()> {
    if scan_root.is_file() {
        return Ok(PathBuf::from(
            file.file_name()
                .or_else(|| scan_root.file_name())
                .ok_or(())?
                .to_string_lossy()
                .as_ref(),
        ));
    }
    let file_path = file.canonicalize().unwrap_or_else(|_| file.to_path_buf());
    let root = scan_root
        .canonicalize()
        .unwrap_or_else(|_| scan_root.to_path_buf());
    file_path
        .strip_prefix(&root)
        .map(|p| p.to_path_buf())
        .map_err(|_| ())
}

fn path_to_file_uri(path: &Path) -> String {
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let posix = normalize_slashes(&canonical.to_string_lossy());
    if posix.len() >= 2 && posix.as_bytes()[1] == b':' {
        return format!("file:///{posix}");
    }
    if posix.starts_with("//") {
        return format!("file:{posix}");
    }
    format!("file://{posix}")
}

fn normalize_slashes(path: &str) -> String {
    path.replace('\\', "/")
}

fn is_repo_relative(path: &str) -> bool {
    !path.starts_with('/')
        && !path.starts_with("//")
        && !path
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() && path.contains(':'))
}

fn strip_leading_slash(path: &str) -> String {
    path.trim_start_matches('/').to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use rustmaninoff_engine::{Finding, Status};

    fn failed_finding(file: &str, id: &str) -> Finding {
        Finding {
            check_id: Arc::from(id),
            check_name: Arc::from("Test check"),
            category: Arc::from("GENERAL"),
            severity: Severity::High,
            status: Status::Failed,
            resource_address: Arc::from("aws_s3_bucket.x"),
            resource_type: Arc::from("aws_s3_bucket"),
            resource_name: Arc::from("x"),
            framework: Arc::from("terraform"),
            file: Arc::from(file),
            start_line: 3,
            end_line: 3,
            guidelines: Some(Arc::from(
                "Adapted from Checkov CKV_AWS_20. https://github.com/bridgecrewio/checkov",
            )),
            skip_reason: None,
        }
    }

    #[test]
    fn relative_uri_strips_windows_separators() {
        assert_eq!(
            sarif_relative_uri(r"nested\dir\main.tf", None),
            "nested/dir/main.tf"
        );
    }

    #[test]
    fn relative_uri_under_scan_root() {
        let root = std::env::current_dir().expect("cwd");
        let nested = root.join("nested").join("main.tf");
        let absolute = nested.canonicalize().unwrap_or(nested);
        let uri = sarif_relative_uri(absolute.to_str().unwrap(), Some(&root));
        assert_eq!(uri, "nested/main.tf");
    }

    #[test]
    fn single_file_scan_uses_basename() {
        let dir = std::env::temp_dir().join(format!("rmaninoff-sarif-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let file = dir.join("nested.tf");
        std::fs::write(&file, "x").expect("write");
        let uri = sarif_relative_uri(file.to_str().unwrap(), Some(&file));
        assert_eq!(uri, "nested.tf");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sarif_emits_srcroot_and_rule_information_uri() {
        let root = std::env::current_dir().expect("cwd");
        let file = root.join("main.tf");
        let finding = failed_finding(file.to_str().unwrap(), "CKV_AWS_20");
        let sarif = render_sarif(
            std::slice::from_ref(&finding),
            &SarifOptions {
                scan_root: Some(&root),
                show_suppressed: false,
            },
        );
        assert!(sarif.contains("\"uriBaseId\": \"%SRCROOT%\""));
        assert!(sarif.contains("\"originalUriBaseIds\""));
        assert!(sarif.contains("\"helpUri\": \"https://github.com/bridgecrewio/checkov\""));
        assert!(sarif.contains("\"partialFingerprints\""));
        assert!(sarif.contains(FINGERPRINT_KEY));
        assert!(sarif.contains("\"message\": {\n            \"text\": \"Test check\"\n          }"));
        assert!(!sarif.contains("Test check aws_s3_bucket"));
    }

    #[test]
    fn sarif_default_help_uri_uses_rustmaninoff_dev() {
        assert_eq!(rule_information_uri(None), "https://rustmaninoff.dev/");
    }

    #[test]
    fn sarif_deduplicates_exact_duplicates_and_keeps_stable_fingerprints() {
        let f1 = failed_finding("main.tf", "CKV_AWS_20");
        let f1_dup = failed_finding("main.tf", "CKV_AWS_20");
        let mut f2_shifted = failed_finding("main.tf", "CKV_AWS_20");
        f2_shifted.start_line = 20;
        f2_shifted.end_line = 25;

        let sarif_dup = render_sarif(&[f1.clone(), f1_dup], &SarifOptions::default());
        let parsed_dup: serde_json::Value = serde_json::from_str(&sarif_dup).expect("valid json");
        let results_dup = parsed_dup["runs"][0]["results"]
            .as_array()
            .expect("results");
        assert_eq!(results_dup.len(), 1);
        let fp1 = results_dup[0]["partialFingerprints"][FINGERPRINT_KEY]
            .as_str()
            .expect("fp1");

        let sarif_shifted = render_sarif(&[f2_shifted], &SarifOptions::default());
        let parsed_shifted: serde_json::Value =
            serde_json::from_str(&sarif_shifted).expect("valid json");
        let results_shifted = parsed_shifted["runs"][0]["results"]
            .as_array()
            .expect("results");
        assert_eq!(results_shifted.len(), 1);
        let fp2 = results_shifted[0]["partialFingerprints"][FINGERPRINT_KEY]
            .as_str()
            .expect("fp2");
        assert_eq!(fp1, fp2);
        assert_eq!(
            results_shifted[0]["locations"][0]["physicalLocation"]["region"]["endLine"],
            25
        );
    }

    #[test]
    fn docker_redundant_resource_omitted_from_properties() {
        let finding = Finding {
            check_id: Arc::from("CKV_DOCKER_5"),
            check_name: Arc::from("Ensure update instructions are not used alone"),
            category: Arc::from("DOCKER"),
            severity: Severity::High,
            status: Status::Failed,
            resource_address: Arc::from("dockerfile.Dockerfile"),
            resource_type: Arc::from("dockerfile"),
            resource_name: Arc::from("Dockerfile"),
            framework: Arc::from("docker"),
            file: Arc::from("Dockerfile"),
            start_line: 1,
            end_line: 1,
            guidelines: None,
            skip_reason: None,
        };
        let sarif = render_sarif(std::slice::from_ref(&finding), &SarifOptions::default());
        assert!(!sarif.contains("resourceAddress"));
    }
}
