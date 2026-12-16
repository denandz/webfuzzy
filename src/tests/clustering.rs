use super::*;

fn feat(
    status: u16,
    len: usize,
    ttfb: u64,
    words: usize,
    lines: usize,
    payload: &str,
) -> ResponseFeatures {
    ResponseFeatures {
        request_id: "00000000-0000-0000-0000-000000000000".into(),
        status_code: status,
        content_type: "text/html".into(),
        response_length: len,
        time_to_first_byte_ms: ttfb,
        response_words: words,
        response_lines: lines,
        content_length_minus_payload: len as i64 - 10,
        payload: Some(payload.to_string()),
    }
}

fn feat_ct(
    status: u16,
    len: usize,
    ttfb: u64,
    words: usize,
    lines: usize,
    payload: &str,
    ct: &str,
) -> ResponseFeatures {
    let mut f = feat(status, len, ttfb, words, lines, payload);
    f.content_type = ct.to_string();
    f
}

/// Mixed-status fixture:
/// - 6x 200s at (1000, 100ms, 100w, 10l)  -> one cluster
/// - 1x 200  at (9000, 100ms, 100w, 10l)   -> outlier (global index 6)
/// - 3x 500s at (300, 50ms, 30w, 3l)       -> own cluster
fn mixed_features() -> Vec<ResponseFeatures> {
    let mut v = Vec::new();
    for i in 0..6 {
        v.push(feat(200, 1000, 100, 100, 10, &format!("bulk-{}", i)));
    }
    v.push(feat(200, 9000, 100, 100, 10, "far"));
    for i in 0..3 {
        v.push(feat(500, 300, 50, 30, 3, &format!("err-{}", i)));
    }
    v
}

#[test]
fn clusters_are_homogeneous_and_indices_are_global() {
    let features = mixed_features();
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 0.0);

    // Two clusters: 6x200 and 3x500, largest first
    assert_eq!(result.clusters.len(), 2);
    assert_eq!(result.clusters[0].features.len(), 6);
    assert_eq!(result.clusters[1].features.len(), 3);
    for c in &result.clusters {
        let status = c.centroid.mode_status_code;
        assert!(
            c.features.iter().all(|f| f.status_code == status),
            "cluster {} mixes status codes",
            c.id
        );
    }
    assert_eq!(result.clusters[0].centroid.mode_status_code, 200);
    assert_eq!(result.clusters[1].centroid.mode_status_code, 500);

    // Outlier is the far 200, addressed by GLOBAL index
    assert_eq!(result.outliers, vec![6]);
    assert_eq!(result.noise_count, 1);
    assert_eq!(features[6].payload.as_deref(), Some("far"));

    // Sample payloads come from the cluster's real members
    assert!(
        result.clusters[0]
            .sample_payloads
            .iter()
            .all(|p| p.starts_with("bulk-"))
    );
    assert!(
        result.clusters[1]
            .sample_payloads
            .iter()
            .all(|p| p.starts_with("err-"))
    );
}

#[test]
fn max_clusters_is_a_global_cap() {
    let features = mixed_features();
    let result = perform_clustering(&features, 1.0, 3, 1, true, None, 0.0);

    // Only the largest cluster survives; the 500s are demoted to outliers
    assert_eq!(result.clusters.len(), 1);
    assert_eq!(result.clusters[0].centroid.mode_status_code, 200);
    assert_eq!(result.outliers, vec![6, 7, 8, 9]);
    assert_eq!(result.noise_count, 4);
}

#[test]
fn clustering_is_deterministic_across_runs() {
    let features = mixed_features();
    let a = perform_clustering(&features, 1.0, 3, 6, true, None, 0.0);
    let b = perform_clustering(&features, 1.0, 3, 6, true, None, 0.0);
    let sig = |r: &DbscanResult| {
        (
            r.clusters
                .iter()
                .map(|c| (c.id, c.centroid.mode_status_code, c.features.len()))
                .collect::<Vec<_>>(),
            r.outliers.clone(),
        )
    };
    assert_eq!(sig(&a), sig(&b));
}

#[test]
fn ttfb_baseline_ref_helper() {
    let mut statuses = HashMap::new();
    statuses.insert(200, 8);
    statuses.insert(500, 2);
    // mode status, mean, ddof=1 stddev above the floor: kept as-is
    let ref_ = ttfb_baseline_ref(&statuses, &[90, 110, 80, 120, 95, 105], 5.0).unwrap();
    assert_eq!(ref_.0, 200);
    assert!((ref_.1 - 100.0).abs() < 1e-9);
    assert!((ref_.2 - 14.4914).abs() < 1e-3);
    // near-stable endpoint: sigma floored to the given jitter
    let ref_ = ttfb_baseline_ref(&statuses, &[100; 10], 50.0).unwrap();
    assert!((ref_.2 - 50.0).abs() < 1e-9);
    // too few samples, or no statuses: no reference
    assert!(ttfb_baseline_ref(&statuses, &[100], 50.0).is_none());
    assert!(ttfb_baseline_ref(&HashMap::new(), &[100, 101], 50.0).is_none());
}

#[test]
fn baseline_scale_flags_anomaly_within_infamily_sigma() {
    // Bulk at 96..109 ms around a 100 ms baseline (sigma 5 ms), plus a
    // +50 ms anomaly and a +5 s sleep. In-family scaling would absorb the
    // +50 ms anomaly into the bulk (its sigma is inflated by the sleep);
    // the baseline reference must flag it.
    let mut features = Vec::new();
    for (i, ttfb) in [96u64, 98, 100, 101, 103, 105, 107, 109]
        .into_iter()
        .enumerate()
    {
        features.push(feat(200, 1000, ttfb, 100, 10, &format!("bulk-{}", i)));
    }
    features.push(feat(200, 1000, 150, 100, 10, "slow"));
    features.push(feat(200, 1000, 6000, 100, 10, "sleep"));

    let result = perform_clustering(&features, 1.0, 3, 6, true, Some((200, 100.0, 5.0)), 0.0);

    assert_eq!(result.clusters.len(), 1);
    assert_eq!(result.clusters[0].features.len(), 8);
    assert_eq!(result.outliers, vec![8, 9]);
}

#[test]
fn other_status_families_keep_their_own_scale() {
    // The reference is for 200s; 500s must be scaled in-family. If the
    // reference were (wrongly) applied to them, their 45..54 ms TTFBs
    // would sit at -110..-92 sigma and all be noise.
    let mut features = Vec::new();
    for (i, ttfb) in (45..=54).enumerate() {
        features.push(feat(500, 300, ttfb as u64, 30, 3, &format!("err-{}", i)));
    }
    let result = perform_clustering(&features, 1.0, 3, 6, true, Some((200, 100.0, 0.5)), 50.0);

    assert_eq!(result.clusters.len(), 1);
    assert_eq!(result.clusters[0].features.len(), 10);
    assert_eq!(result.noise_count, 0);
}

#[test]
fn no_timing_ignores_the_reference() {
    // With --disable-timing the TTFB column is absent; the reference
    // must be a no-op and the layout [length, words, lines] holds.
    let features = mixed_features();
    let result = perform_clustering(&features, 1.0, 3, 6, false, Some((200, 100.0, 5.0)), 50.0);
    assert_eq!(result.clusters.len(), 2);
    assert_eq!(result.outliers, vec![6]);
}

#[test]
fn jitter_floor_applies_to_other_families() {
    // A 500 family split 40/60 ms: in-family sigma (10 ms) breaks it
    // into two clusters, the 50 ms floor merges it into one.
    let mut features = Vec::new();
    for (i, ttfb) in [40u64, 40, 40, 60, 60, 60].into_iter().enumerate() {
        features.push(feat(500, 300, ttfb, 30, 3, &format!("err-{}", i)));
    }
    let no_floor = perform_clustering(&features, 1.0, 3, 6, true, None, 0.0);
    assert_eq!(no_floor.clusters.len(), 2);
    let floored = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);
    assert_eq!(floored.clusters.len(), 1);
    assert_eq!(floored.clusters[0].features.len(), 6);
    assert_eq!(floored.noise_count, 0);
}

#[test]
fn content_type_split_forms_two_clusters() {
    // Identical responses except content type: html vs json must split.
    let mut features = Vec::new();
    for i in 0..6 {
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("html-{}", i),
            "text/html",
        ));
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("json-{}", i),
            "application/json",
        ));
    }
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);

    assert_eq!(result.clusters.len(), 2);
    assert_eq!(result.noise_count, 0);
    let sizes: Vec<usize> = result.clusters.iter().map(|c| c.features.len()).collect();
    assert_eq!(sizes, vec![6, 6]);

    // Deterministic tie-breaker: equal-size clusters must always get the
    // same ids (HashMap iteration order must not leak through).
    for _ in 0..25 {
        let again = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);
        assert_eq!(
            again
                .clusters
                .iter()
                .map(|c| (c.id, c.features[0].content_type.clone()))
                .collect::<Vec<_>>(),
            result
                .clusters
                .iter()
                .map(|c| (c.id, c.features[0].content_type.clone()))
                .collect::<Vec<_>>(),
            "equal-size cluster ids must be stable across runs"
        );
    }
}

#[test]
fn rare_content_type_is_an_outlier() {
    // One json response in a sea of html: too few to form a cluster,
    // must be flagged as noise.
    let mut features = Vec::new();
    for i in 0..8 {
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("html-{}", i),
            "text/html",
        ));
    }
    features.push(feat_ct(200, 1000, 100, 50, 5, "json", "application/json"));
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);

    assert_eq!(result.clusters.len(), 1);
    assert_eq!(result.clusters[0].features.len(), 8);
    assert_eq!(result.outliers, vec![8]);
}

#[test]
fn content_type_matching_strips_parameters() {
    // "text/html; charset=UTF-8" lands in the text/html column.
    let mut features = Vec::new();
    for i in 0..6 {
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("a-{}", i),
            "text/html; charset=UTF-8",
        ));
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("b-{}", i),
            "text/html",
        ));
    }
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);

    assert_eq!(result.clusters.len(), 1);
    assert_eq!(result.clusters[0].features.len(), 12);
    assert_eq!(result.noise_count, 0);
}

#[test]
fn non_canonical_case_content_type_is_unknown() {
    // "Text/HTML" deliberately misses the canonical column; the six
    // variants form their own cluster via the unknown column and the
    // json response is the outlier.
    let mut features = Vec::new();
    for i in 0..6 {
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("weird-{}", i),
            "Text/HTML; charset=UTF-8",
        ));
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("html-{}", i),
            "text/html",
        ));
    }
    features.push(feat_ct(200, 1000, 100, 50, 5, "json", "application/json"));
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);

    assert_eq!(result.clusters.len(), 2);
    let sizes: Vec<usize> = result.clusters.iter().map(|c| c.features.len()).collect();
    assert_eq!(sizes, vec![6, 6]);
    assert_eq!(result.outliers, vec![12]);
}

#[test]
fn length_dominant_outlier_distance() {
    // The far 200 (response index 6) stands out on length alone.
    let features = mixed_features();
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 0.0);
    assert_eq!(result.outliers, vec![6]);

    let d = &result.outlier_distances[&6];
    // Nearest neighbour is one of the six identical bulk 200s.
    assert!(
        d.nearest_entry < 6,
        "nearest neighbour must be a bulk 200, got {}",
        d.nearest_entry
    );
    assert_eq!(features[d.nearest_entry].status_code, 200);
    // The recorded neighbour cluster actually contains the neighbour.
    let cluster_id = d
        .nearest_cluster
        .expect("nearest neighbour must belong to a cluster");
    assert!(
        result.clusters[cluster_id]
            .features
            .iter()
            .any(|f| f == &features[d.nearest_entry]),
        "nearest neighbour (entry {}) must be a member of cluster {}",
        d.nearest_entry,
        cluster_id
    );
    // Length dominates the per-feature breakdown.
    let rest = d.words_sq + d.lines_sq + d.content_type_sq + d.ttfb_sq.unwrap_or(0.0);
    assert!(
        d.length_sq > rest,
        "length_sq {} should dominate rest {}",
        d.length_sq,
        rest
    );
}

#[test]
fn content_type_dominant_outlier_distance() {
    // One json response in a sea of html (response index 8): only the
    // one-hot content-type block differs.
    let mut features = Vec::new();
    for i in 0..8 {
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("html-{}", i),
            "text/html",
        ));
    }
    features.push(feat_ct(200, 1000, 100, 50, 5, "json", "application/json"));
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);
    assert_eq!(result.outliers, vec![8]);

    let d = &result.outlier_distances[&8];
    assert!(d.nearest_entry < 8);
    // The one-hot swap is the only difference: a non-trivial z-distance
    // (the two columns have different sigmas, so it is not exactly 2).
    assert!(d.content_type_sq > 1.0);
    let rest = d.length_sq + d.words_sq + d.lines_sq + d.ttfb_sq.unwrap_or(0.0);
    assert!(
        d.content_type_sq > rest,
        "content_type_sq {} should dominate rest {}",
        d.content_type_sq,
        rest
    );
}

#[test]
fn words_dominant_outlier_distance() {
    // One response with a very different word count (response index 8).
    let mut features = Vec::new();
    for i in 0..8 {
        features.push(feat(200, 1000, 100, 50, 5, &format!("w-{}", i)));
    }
    features.push(feat(200, 1000, 100, 950, 5, "many-words"));
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);
    assert_eq!(result.outliers, vec![8]);

    let d = &result.outlier_distances[&8];
    assert!(d.nearest_entry < 8);
    let rest = d.length_sq + d.lines_sq + d.content_type_sq + d.ttfb_sq.unwrap_or(0.0);
    assert!(
        d.words_sq > rest,
        "words_sq {} should dominate rest {}",
        d.words_sq,
        rest
    );
}

#[test]
fn demoted_family_falls_back_to_same_status() {
    // max_clusters=1 demotes the 500 cluster: the demoted 500s become
    // outliers whose family has no surviving cluster, so the fallback
    // candidate set is all same-status responses.
    let features = mixed_features();
    let result = perform_clustering(&features, 1.0, 3, 1, true, None, 0.0);
    assert_eq!(result.outliers, vec![6, 7, 8, 9]);

    // Each demoted 500's nearest neighbour is one of the other two
    // identical 500s, at zero distance.
    for &o in &[7, 8, 9] {
        let d = &result.outlier_distances[&o];
        assert_eq!(
            features[d.nearest_entry].status_code, 500,
            "demoted 500 {} should match a 500, got {}",
            o, d.nearest_entry
        );
        let total =
            d.length_sq + d.words_sq + d.lines_sq + d.content_type_sq + d.ttfb_sq.unwrap_or(0.0);
        assert!(total == 0.0, "identical 500s must be at zero distance");
        // Fallback neighbours come from the unclustered family: no cluster.
        assert!(d.nearest_cluster.is_none());
    }

    // The 200 outlier still matches a surviving 200 cluster member.
    let d = &result.outlier_distances[&6];
    assert_eq!(features[d.nearest_entry].status_code, 200);
    assert!(d.length_sq > 0.0);
    assert!(d.nearest_cluster.is_some());
}

#[test]
fn offset_family_outlier_distance() {
    // ensure distances for all status code families (not just the main one, 0,)
    // function as expected
    let mut features = Vec::new();
    for i in 0..4 {
        features.push(feat(200, 500, 100, 40, 4, &format!("ok-{}", i)));
    }
    for i in 0..4 {
        features.push(feat(500, 200, 40, 20, 2, &format!("err-{}", i)));
    }
    // Same-length payload as the other 500s, so the family is not
    // reflective and the length outlier is judged on raw length.
    features.push(feat(500, 9000, 40, 20, 2, "far50")); // response index 8

    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 0.0);
    assert_eq!(result.outliers, vec![8]);

    let d = &result.outlier_distances[&8];
    assert!(
        (4..8).contains(&d.nearest_entry),
        "500 outlier's nearest neighbour must be a 500 cluster member, got {}",
        d.nearest_entry
    );
    assert!(d.length_sq > 0.0);
}

#[test]
fn no_header_and_unknown_content_types_separate() {
    // html, missing header, and an unknown type: three groups.
    let mut features = Vec::new();
    for i in 0..5 {
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("html-{}", i),
            "text/html",
        ));
        features.push(feat_ct(200, 1000, 100, 50, 5, &format!("none-{}", i), ""));
        features.push(feat_ct(
            200,
            1000,
            100,
            50,
            5,
            &format!("gif-{}", i),
            "image/gif",
        ));
    }
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 50.0);

    assert_eq!(result.clusters.len(), 3);
    assert_eq!(result.noise_count, 0);
}

/// y = 600 + 3x, with the payload itself providing the length.
fn reflected_features(count: usize) -> Vec<ResponseFeatures> {
    (1..=count)
        .map(|x| feat(200, 600 + 3 * x, 100, 100, 10, &"a".repeat(x)))
        .collect()
}

fn refs(features: &[ResponseFeatures]) -> Vec<&ResponseFeatures> {
    features.iter().collect()
}

#[test]
fn reflection_is_detected_and_slope_recovered() {
    let features = reflected_features(50);
    let (rho, slope) = reflection_regression(&refs(&features)).expect("detected");
    assert!(rho > REFLECTION_CORRELATION_THRESHOLD);
    assert!((slope - 3.0).abs() < 0.1);
}

#[test]
fn giant_responses_do_not_disable_reflection() {
    let mut features = reflected_features(200);
    // Two ~250KB error dumps on 1-byte payloads.
    features.push(feat(200, 250_000, 100, 50, 40, "1"));
    features.push(feat(200, 249_000, 100, 50, 40, "2"));
    let (rho, slope) = reflection_regression(&refs(&features)).expect("still detected");
    assert!(rho > REFLECTION_CORRELATION_THRESHOLD);
    assert!((slope - 3.0).abs() < 0.5);
}

#[test]
fn length_capped_reflection_is_still_detected() {
    // Payloads beyond 255 chars reflect at a constant length.
    let features: Vec<ResponseFeatures> = (1..=300)
        .map(|x| feat(200, 600 + 3 * x.min(255), 100, 100, 10, &"a".repeat(x)))
        .collect();
    let (rho, slope) = reflection_regression(&refs(&features)).expect("still detected");
    assert!(rho > REFLECTION_CORRELATION_THRESHOLD);
    assert!((slope - 3.0).abs() < 0.5);
}

#[test]
fn constant_length_is_not_reflection() {
    let features: Vec<ResponseFeatures> = (1..=20)
        .map(|x| feat(200, 500, 100, 100, 10, &"a".repeat(x)))
        .collect();
    assert!(reflection_regression(&refs(&features)).is_none());
}

#[test]
fn reflecting_cluster_reports_uniform_residual() {
    let features = reflected_features(30);
    let result = perform_clustering(&features, 1.0, 3, 6, true, None, 0.0);
    let obs = analyze_clusters(&result, None);
    assert!(
        obs.iter()
            .any(|l| l.contains("Reflection residual: 600 bytes (uniform)")),
        "expected uniform reflection residual line, got: {:?}",
        obs
    );
}

#[test]
fn reflecting_cluster_reports_residual_spread() {
    let mut features = reflected_features(30);
    // One member echoes 200 bytes short of the line. Wide enough
    // tolerance that it stays inside the cluster, where the
    // residual spread gives it away.
    features.push(feat(200, 700, 100, 100, 10, &"a".repeat(100)));
    let result = perform_clustering(&features, 6.0, 3, 6, true, None, 0.0);
    let obs = analyze_clusters(&result, None);
    assert!(
        obs.iter()
            .any(|l| l.starts_with("    Reflection residual: mean") && l.contains("min 400")),
        "expected residual spread line, got: {:?}",
        obs
    );
}
