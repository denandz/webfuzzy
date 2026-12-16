use clap::Parser;
use crate::fuzzing::Error;

#[test]
fn wordlist_missing_file_reports_path() {
    let args = Parser::parse_from(["webfuzzy", "--wordlist", "/nonexistent/words.txt"]);
    let err = super::load_wordlist(&args).unwrap_err();
    match err {
        Error::Io {
            action,
            path,
            source,
        } => {
            assert_eq!(action, "read");
            assert!(path.to_string_lossy().ends_with("words.txt"));
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
        }
        other => panic!("expected Io variant, got: {other:?}"),
    }
}
