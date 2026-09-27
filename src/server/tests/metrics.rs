use super::*;

#[test]
fn unknown_response_codes_are_grouped() {
    assert_eq!(rcode_label(ResponseCode::Unknown(4000)), "other");
    assert_eq!(rcode_label(ResponseCode::NXDomain), "nxdomain");
}

#[test]
fn encrypted_transports_are_labelled_by_protocol() {
    assert_eq!(transport_label(Protocol::Tls), "tls");
    assert_eq!(transport_label(Protocol::Https), "https");
}
