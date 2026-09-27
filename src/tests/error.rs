use super::*;

#[derive(Debug, Error)]
#[error("outer")]
struct Outer(#[source] Middle);

#[derive(Debug, Error)]
#[error("middle")]
struct Middle(#[source] Inner);

#[derive(Debug, Error)]
#[error("inner")]
struct Inner;

#[test]
fn formats_error_without_source() {
    assert_eq!(ErrorChain(&Inner).to_string(), "inner");
}

#[test]
fn formats_every_source_in_order() {
    let err = Outer(Middle(Inner));
    assert_eq!(ErrorChain(&err).to_string(), "outer: middle: inner");
}
