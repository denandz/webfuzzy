//! Offline re-analysis of a previous run's report file
//! (`report_*.json` or its xz-compressed form `report_*.json.xz`).
//! Re-computes the DBSCAN clustering from the recorded responses and
//! displays the results without sending any requests.

use std::io::Read;
use std::path::Path;

use crate::cli::Args;
use crate::clustering;
use crate::error::Error;
use crate::fuzzing::{self, FuzzingResult};
use crate::logging::Report;
use crate::reporting;

/// Read an end-of-run report file from a previous run.
///
/// Accepts both plain `report_*.json` files and the xz-compressed
/// `report_*.json.xz` form that large reports are automatically saved as.
/// Compression is transparent: the JSON is parsed directly out of the
/// decoded stream.
pub fn load_report(path: &Path) -> Result<Report, Error> {
    let file = std::fs::File::open(path).map_err(|e| Error::io("read", path, e))?;

    let mut reader: Box<dyn Read> = if path.extension().is_some_and(|e| e == "xz") {
        Box::new(xz2::read::XzDecoder::new(file))
    } else {
        Box::new(file)
    };

    let report: Report = serde_json::from_reader(&mut reader).map_err(|e| {
        Error::json(
            format!("'{}' is not a valid webfuzzy report file", path.display()),
            e,
        )
    })?;
    Ok(report)
}

/// Re-compute the clustering from a stored report.
///
/// Response features are taken verbatim from the recorded run, and the
/// baseline TTFB reference is rebuilt from the recorded baseline (so the
/// current `--timing-jitter` floor applies). The current `--max-clusters`
/// and `--disable-timing` settings shape the re-computed result.
pub fn reanalyze(report: &Report, args: &Args) -> Result<FuzzingResult, Error> {
    let stored = report
        .fuzzing
        .as_ref()
        .ok_or(Error::NoFuzzingData)?;
    if stored.response_features.is_empty() {
        return Err(Error::NoResponses);
    }

    let ttfb_ref = (!args.disable_timing)
        .then(|| {
            report.baseline.as_ref().and_then(|b| {
                clustering::ttfb_baseline_ref(&b.status_codes, &b.ttfbs, args.timing_jitter)
            })
        })
        .flatten();

    let clustering_result = clustering::perform_clustering(
        &stored.response_features,
        fuzzing::CLUSTER_TOLERANCE,
        fuzzing::CLUSTER_MIN_SAMPLES,
        args.max_clusters,
        !args.disable_timing,
        ttfb_ref,
        args.timing_jitter,
    );

    Ok(FuzzingResult {
        total_requests: stored.total_requests,
        successful_requests: stored.successful_requests,
        failed_requests: stored.failed_requests,
        status_codes: stored.status_codes.clone(),
        clustering_result,
        response_features: stored.response_features.clone(),
        payload_length_correlation: stored.payload_length_correlation,
        ttfb_baseline_ref: ttfb_ref,
    })
}

/// Read one file, re-compute, print. No network I/O.
pub fn run_replay(args: &Args, path: &Path) -> Result<(), Error> {
    println!("{}", "Webfuzzy - offline re-analysis");
    println!("{}", "=".repeat(40));
    println!("Report: {}", path.display());

    let report = load_report(path)?;
    let info = &report.scan_info;
    println!("Target: {}", info.target_url);
    println!("Method: {}", info.method);
    println!("Run ID: {}", info.run_id);
    println!(
        "Scanned: {} -> {}",
        info.start_time,
        info.end_time.as_deref().unwrap_or("incomplete")
    );
    println!();

    let result = reanalyze(&report, args)?;

    if let Some(stored) = &report.fuzzing {
        println!(
            "[.] Original run: {} cluster(s), {} outlier(s) - recomputed with current settings: {} cluster(s), {} outlier(s)",
            stored.clustering_result.clusters.len(),
            stored.clustering_result.noise_count,
            result.clustering_result.clusters.len(),
            result.clustering_result.noise_count,
        );
        println!();
    }

    if args.disable_timing {
        println!("[.] Timing analysis disabled - TTFB excluded from clustering");
        println!();
    }

    reporting::print_fuzzing_summary(&result);
    reporting::print_outlier_details(&result);
    Ok(())
}

#[cfg(test)]
mod tests {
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
        let err = load_report(Path::new("/nonexistent/webfuzzy_test_report.json"))
            .unwrap_err();
        match err {
            Error::Io { action, path, source } => {
                assert_eq!(action, "read");
                assert!(path.to_string_lossy().ends_with("webfuzzy_test_report.json"));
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
        report
            .fuzzing
            .as_mut()
            .unwrap()
            .response_features
            .clear();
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
}
