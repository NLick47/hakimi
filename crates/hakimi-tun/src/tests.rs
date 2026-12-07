use super::client_hello::{parse_client_hello, ParseError};
use super::fragment::split_client_hello;
use super::testutil::real_client_hello;

#[test]
fn a_real_rustls_client_hello_yields_its_sni() {
    let bytes = real_client_hello("www.example.com");
    let hello = parse_client_hello(&bytes).unwrap();
    assert_eq!(hello.sni, "www.example.com");
    assert!(!hello.has_ech);
    assert_eq!(&bytes[hello.sni_range.clone()], b"www.example.com");
}

#[test]
fn trailing_tcp_bytes_do_not_change_the_record_end() {
    let mut bytes = real_client_hello("www.example.com");
    bytes.extend_from_slice(b"HTTP/1.1 trailing bytes");
    let hello = parse_client_hello(&bytes).unwrap();
    assert_eq!(hello.sni, "www.example.com");
    let record_end = 5 + u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    assert!(record_end < bytes.len());
    assert_eq!(
        hello.record.len(),
        record_end,
        "the parser must stop at the record length, not swallow trailing TCP bytes"
    );
}

#[test]
fn a_truncated_client_hello_is_not_treated_as_a_complete_one() {
    let bytes = real_client_hello("www.example.com");
    assert_eq!(
        parse_client_hello(&bytes[..bytes.len() - 10]).unwrap_err(),
        ParseError::Truncated
    );
}

#[test]
fn non_tls_bytes_are_rejected() {
    assert_eq!(
        parse_client_hello(b"GET / HTTP/1.1\r\n").unwrap_err(),
        ParseError::NotTls
    );
}

#[test]
fn fragmenting_a_real_client_hello_produces_valid_tls_records() {
    let bytes = real_client_hello("www.example.com");
    let hello = parse_client_hello(&bytes).unwrap();
    let records = split_client_hello(&hello, 4);
    assert_eq!(records.len(), 4);
    let mut reassembled = Vec::new();
    for record in &records {
        assert_eq!(record[0], 0x16);
        assert_eq!(record[2], 0x04, "minor_ver must be set to TLS 1.3 like lumine");
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        assert_eq!(record.len(), 5 + len);
        assert!(len > 0);
        reassembled.extend_from_slice(&record[5..]);
    }
    assert_eq!(reassembled, hello.record[5..]);
}

#[test]
fn a_sni_name_is_split_at_the_last_dot() {
    let bytes = real_client_hello("sub.deep.example.com");
    let hello = parse_client_hello(&bytes).unwrap();
    let records = split_client_hello(&hello, 2);
    assert_eq!(records.len(), 2);
    let first_payload = &records[0][5..];
    let second_payload = &records[1][5..];
    let sni_start = hello.sni_range.start - 5;
    let dot = hello.sni.rfind('.').unwrap();
    let expected = sni_start + dot;
    assert!(first_payload.len() >= expected);
    assert_eq!(second_payload.first(), Some(&b'.'));
}

#[test]
fn one_record_leaves_the_client_hello_untouched() {
    let bytes = real_client_hello("www.example.com");
    let hello = parse_client_hello(&bytes).unwrap();
    assert_eq!(split_client_hello(&hello, 1), vec![hello.record.to_vec()]);
}
