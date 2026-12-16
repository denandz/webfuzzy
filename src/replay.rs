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
#[path = "tests/replay.rs"]
mod tests;
