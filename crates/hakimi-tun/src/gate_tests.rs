use super::gate::{ClientHelloGate, GateResult};
use super::testutil::real_client_hello;

fn collect_record_payloads(records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in records {
        let len = u16::from_be_bytes([record[3], record[4]]) as usize;
        assert_eq!(record.len(), 5 + len);
        out.extend_from_slice(&record[5..]);
    }
    out
}

#[test]
fn a_client_hello_split_across_tcp_segments_is_fragmented() {
    let hello = real_client_hello("www.example.com");
    let mut gate = ClientHelloGate::new(4);

    // Deliberately split inside the SNI region, one byte at a time at first.
    let first = &hello[..10];
    assert!(matches!(gate.feed(first), GateResult::NeedMore));
    let second = &hello[10..100];
    assert!(matches!(gate.feed(second), GateResult::NeedMore));
    let rest = &hello[100..];
    match gate.feed(rest) {
        GateResult::Fragmented {
            sni,
            records,
            whole,
            trailing,
        } => {
            assert_eq!(sni, "www.example.com");
            assert_eq!(records.len(), 4);
            assert!(trailing.is_empty());
            assert_eq!(whole, hello, "the original record must be preserved");
            assert_eq!(collect_record_payloads(&records), hello[5..]);
        }
        other => panic!("expected Fragmented, got {other:?}"),
    }
}

#[test]
fn trailing_bytes_after_the_client_hello_are_preserved() {
    let mut hello = real_client_hello("www.example.com");
    hello.extend_from_slice(b"EXTRA-TCP-BYTES");
    let mut gate = ClientHelloGate::new(4);
    match gate.feed(&hello) {
        GateResult::Fragmented {
            records, trailing, ..
        } => {
            assert_eq!(trailing, b"EXTRA-TCP-BYTES");
            assert_eq!(collect_record_payloads(&records), {
                let n = 5 + u16::from_be_bytes([hello[3], hello[4]]) as usize;
                hello[5..n].to_vec()
            });
        }
        other => panic!("expected Fragmented, got {other:?}"),
    }
}

#[test]
fn non_tls_first_bytes_are_passed_through_untouched() {
    let mut gate = ClientHelloGate::new(4);
    let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    match gate.feed(request) {
        GateResult::PassThrough(data) => assert_eq!(data, request),
        other => panic!("expected PassThrough, got {other:?}"),
    }
}

#[test]
fn after_completion_everything_is_passed_through() {
    let hello = real_client_hello("www.example.com");
    let mut gate = ClientHelloGate::new(4);
    assert!(matches!(gate.feed(&hello), GateResult::Fragmented { .. }));
    assert!(gate.is_done());
    match gate.feed(b"later bytes") {
        GateResult::PassThrough(data) => assert_eq!(data, b"later bytes"),
        other => panic!("expected PassThrough, got {other:?}"),
    }
}
