#[test]
fn query_preserves_sub_delims() {
    // sub-delims and other legal query bytes must go out literally
    assert_eq!(super::percent_encode_query("foo=!'"), "foo=!'");
    assert_eq!(
        super::percent_encode_query("a=1&b=$()*,;=+:@/?.~_-"),
        "a=1&b=$()*,;=+:@/?.~_-"
    );
}

#[test]
fn query_encodes_only_illegal_bytes() {
    assert_eq!(super::percent_encode_query("a b"), "a%20b"); // space
    assert_eq!(super::percent_encode_query("a#b"), "a%23b"); // fragment delim
    assert_eq!(super::percent_encode_query("a\tb"), "a%09b"); // control
    assert_eq!(super::percent_encode_query("a§b"), "a%C2%A7b"); // non-ASCII
    assert_eq!(super::percent_encode_query("100%"), "100%25"); // bare %
}

#[test]
fn query_preserves_valid_pct_encoded() {
    // existing %XX is kept verbatim (not double-encoded)
    assert_eq!(super::percent_encode_query("a=%41b"), "a=%41b");
    assert_eq!(super::percent_encode_query("a=%zz"), "a=%25zz");
}

#[test]
fn path_encoding_unchanged() {
    assert_eq!(super::percent_encode_path("/a/§b?c"), "/a/%C2%A7b%3Fc"); // ? delimits the query
    assert_eq!(super::percent_encode_path("/!'"), "/!'");
    assert_eq!(super::percent_encode_path("/100%"), "/100%25");
}
