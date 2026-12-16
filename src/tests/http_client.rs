    use super::*;

    #[test]
    fn query_payload_bytes_pass_through() {
        let uri = build_uri("http://example.com/test?foo=bar!').drop();--").unwrap();
        assert_eq!(
            uri.to_string(),
            "http://example.com/test?foo=bar!').drop();--"
        );
    }

    #[test]
    fn query_illegal_bytes_are_encoded() {
        // space and non-ASCII (the § marker) must be pct-encoded to keep
        // the request line legal; existing %XX is preserved verbatim
        let uri = build_uri("http://example.com/test?foo=%C2%A7bar%C2%A7 baz%41%").unwrap();
        assert_eq!(
            uri.to_string(),
            "http://example.com/test?foo=%C2%A7bar%C2%A7%20baz%41%25"
        );
    }

    #[test]
    fn fragment_hash_in_query_is_encoded_not_dropped() {
        let uri = build_uri("http://example.com/?a=1#x").unwrap();
        assert_eq!(uri.to_string(), "http://example.com/?a=1%23x");
    }

    #[test]
    fn extract_headers_lowercases_and_preserves_bytes() {
        let mut map = http::HeaderMap::new();
        map.append(
            "X-Mixed-Case",
            hyper::header::HeaderValue::from_static("v1"),
        );
        map.append(
            "x-mixed-case",
            hyper::header::HeaderValue::from_static("v2"),
        );
        // non-ASCII value bytes (0xC2 0xA7 = §) must survive, not blank out
        map.append(
            "X-Bin",
            hyper::header::HeaderValue::from_bytes(&[0xC2, 0xA7]).unwrap(),
        );
        let out = extract_headers(&map);
        // names lowercased; duplicate name preserved (both values, adjacent);
        // sorted by name
        assert_eq!(
            out,
            vec![
                ("x-bin".to_string(), "\u{00A7}".to_string()),
                ("x-mixed-case".to_string(), "v1".to_string()),
                ("x-mixed-case".to_string(), "v2".to_string()),
            ]
        );
    }

    #[test]
    fn path_is_preserved_raw() {
        let uri = build_uri("http://example.com/a/../../../q?x=1").unwrap();
        assert_eq!(uri.to_string(), "http://example.com/a/../../../q?x=1");
    }

    #[test]
    fn build_uri_rejects_missing_scheme() {
        // no "://" anywhere in the string
        assert!(matches!(
            build_uri("example.com/path"),
            Err(Error::MissingScheme { .. })
        ));
        // single-colon schemes are not accepted either
        assert!(matches!(
            build_uri("http:example.com"),
            Err(Error::MissingScheme { .. })
        ));
    }

    #[test]
    fn build_uri_rejects_malformed_authority() {
        // empty scheme:authority fails url::Url validation
        assert!(matches!(
            build_uri("://path"),
            Err(Error::InvalidUrl { .. })
        ));
    }

    #[test]
    fn build_uri_rejects_non_ascii_authority() {
        // url::Url::parse accepts IDNA hosts, but http::Uri::from_str
        // requires ASCII - the reconstructed URI must be rejected
        assert!(matches!(
            build_uri("http://exämple.com/"),
            Err(Error::InvalidUri { .. })
        ));
    }

    #[test]
    fn error_messages_include_context() {
        let err = build_uri("example.com").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("example.com"), "message must name the input: {msg}");
        assert!(msg.contains("missing scheme"), "got: {msg}");

        let err = build_uri("://path").unwrap_err();
        // context + source chain both render
        let msg = err.to_string();
        assert!(msg.contains("invalid URL"), "got: {msg}");
    }
