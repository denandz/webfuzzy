use super::*;

fn h(k: &str, v: &str) -> (String, String) {
    (k.to_string(), v.to_string())
}

#[test]
fn headers_have_span_any_key_or_value() {
    let m = b"\xC2\xA7";
    assert!(headers_have_span(&[h("X-§K§ey", "v")], m));
    assert!(headers_have_span(&[h("X-Key", "§v§")], m));
    assert!(!headers_have_span(&[h("X-Key", "v")], m));
    assert!(!headers_have_span(&[], m));
}

#[test]
fn inject_headers_key_and_value_independent() {
    let m = b"\xC2\xA7";
    // span in key only
    let out = inject_headers(&[h("§X§-Key", "static")], m, b"P");
    assert_eq!(out, vec![("P-Key".to_string(), "static".to_string())]);
    // span in value only
    let out = inject_headers(&[h("X-Key", "§v§al")], m, b"P");
    assert_eq!(out, vec![("X-Key".to_string(), "Pal".to_string())]);
    // spans in both key and value
    let out = inject_headers(&[h("§k§ey", "§v§")], m, b"P");
    assert_eq!(out, vec![("Pey".to_string(), "P".to_string())]);
    // no span passes through unchanged
    let out = inject_headers(&[h("X-Key", "v")], m, b"P");
    assert_eq!(out, vec![h("X-Key", "v")]);
    // multiple headers, only the spanned one changes
    let out = inject_headers(&[h("A", "1"), h("§B§", "2")], m, b"P");
    assert_eq!(out, vec![h("A", "1"), ("P".to_string(), "2".to_string())]);
}

#[test]
fn collapse_headers_removes_markers() {
    let m = b"\xC2\xA7";
    let out = collapse_headers(&[h("§X§-Key", "§orig§val")], m);
    assert_eq!(out, vec![("X-Key".to_string(), "origval".to_string())]);
    // no span -> unchanged
    let out = collapse_headers(&[h("X-Key", "v")], m);
    assert_eq!(out, vec![h("X-Key", "v")]);
}
