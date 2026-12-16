use super::*;
use crate::http_client::ResponseFeatures;
use std::collections::HashMap;
use std::path::PathBuf;

/// Scratch dir removed on drop (avoids a `tempfile` dev-dependency).
struct TmpDir(PathBuf);
impl TmpDir {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("webfuzzy_test_{}_{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TmpDir(path)
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_report() -> Report {
    let features = ResponseFeatures {
        request_id: "00000000-0000-0000-0000-000000000000".into(),
        status_code: 200,
        content_type: "text/html".into(),
        response_length: 100,
        time_to_first_byte_ms: 42,
        response_words: 10,
        response_lines: 2,
        content_length_minus_payload: 0,
        payload: Some("x".into()),
    };
    let fuzzing = crate::fuzzing::FuzzingResult {
        total_requests: 1,
        successful_requests: 1,
        failed_requests: 0,
        status_codes: [(200u16, 1)].into(),
        clustering_result: clustering::DbscanResult {
            clusters: Vec::new(),
            outliers: Vec::new(),
            noise_count: 1,
            reflection: Vec::new(),
            reflection_slopes: std::collections::BTreeMap::new(),
            outlier_distances: HashMap::new(),
        },
        response_features: vec![features],
        payload_length_correlation: None,
        ttfb_baseline_ref: None,
    };
    Report {
        summary: crate::logging::ScanSummary {
            total_requests: 1,
            total_responses: 1,
            total_errors: 0,
            baseline_stable: true,
        },
        version: "test".into(),
        scan_info: crate::logging::ScanInfo {
            tool_version: "test".into(),
            run_id: "test".into(),
            target_url: "https://example.com".into(),
            method: "GET".into(),
            start_time: "2026-01-01T00:00:00Z".into(),
            end_time: Some("2026-01-01T00:01:00Z".into()),
            arguments: Vec::new(),
        },
        baseline: None,
        fuzzing: Some(fuzzing),
    }
}

#[test]
fn load_report_plain_json() {
    let dir = TmpDir::new("plain");
    let path = dir.0.join("report_test.json");
    std::fs::write(&path, serde_json::to_vec(&sample_report()).unwrap()).unwrap();

    let report = load_report(&path).unwrap();
    assert_eq!(report.fuzzing.as_ref().unwrap().total_requests, 1);
}

#[test]
fn load_report_json_xz() {
    let dir = TmpDir::new("xz");
    let path = dir.0.join("report_test.json.xz");
    // Compress the same way logging.rs::compress_xz does: the xz
    // encoder is a Read stream that compresses on the fly.
    let plain_path = dir.0.join("report_test.json");
    let plain = serde_json::to_vec(&sample_report()).unwrap();
    std::fs::write(&plain_path, &plain).unwrap();
    let mut enc = xz2::read::XzEncoder::new(std::fs::File::open(&plain_path).unwrap(), 6);
    let mut out = std::fs::File::create(&path).unwrap();
    std::io::copy(&mut enc, &mut out).unwrap();
    out.sync_all().unwrap();

    let report = load_report(&path).unwrap();
    assert_eq!(report.fuzzing.as_ref().unwrap().total_requests, 1);
    assert_eq!(report.scan_info.target_url, "https://example.com");
}

#[test]
fn load_report_rejects_invalid_file() {
    let dir = TmpDir::new("invalid");
    let path = dir.0.join("report_test.json");
    std::fs::write(&path, "not json").unwrap();
    let err = load_report(&path).unwrap_err();
    // malformed JSON must surface as the Json variant, with the path
    // named in the context
    assert!(matches!(err, Error::Json { .. }), "got: {err:?}");
    assert!(err.to_string().contains("report_test.json"));
}

#[test]
fn load_report_missing_file_names_the_path() {
    let err = load_report(Path::new("/nonexistent/webfuzzy_test_report.json")).unwrap_err();
    match err {
        Error::Io {
            action,
            path,
            source,
        } => {
            assert_eq!(action, "read");
            assert!(
                path.to_string_lossy()
                    .ends_with("webfuzzy_test_report.json")
            );
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("expected Io variant, got: {other:?}"),
    }
}

/// Default Args for reanalyze tests (all clap defaults).
fn default_args() -> Args {
    use clap::Parser;
    Args::parse_from(["webfuzzy"])
}

#[test]
fn reanalyze_rejects_report_without_fuzzing_data() {
    let mut report = sample_report();
    report.fuzzing = None;
    let err = reanalyze(&report, &default_args()).unwrap_err();
    assert!(matches!(err, Error::NoFuzzingData), "got: {err:?}");
    assert!(err.to_string().contains("older webfuzzy"));
}

#[test]
fn reanalyze_rejects_report_with_no_responses() {
    let mut report = sample_report();
    report.fuzzing.as_mut().unwrap().response_features.clear();
    let err = reanalyze(&report, &default_args()).unwrap_err();
    assert!(matches!(err, Error::NoResponses), "got: {err:?}");
}

#[test]
fn reanalyze_recomputes_from_sample_report() {
    let report = sample_report();
    // sanity: the happy path still works with default args
    let result = reanalyze(&report, &default_args()).unwrap();
    assert_eq!(result.total_requests, 1);
    assert_eq!(result.successful_requests, 1);
    assert_eq!(result.response_features.len(), 1);
}
