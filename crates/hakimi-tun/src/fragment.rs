use super::client_hello::{ClientHello, TLS_RECORD_HEADER_LEN};

/// Split the first TLS record at the last dot of the SNI name.
/// Returns it unchanged when `records <= 1`.
pub fn split_client_hello(hello: &ClientHello<'_>, records: usize) -> Vec<Vec<u8>> {
    if records <= 1 || hello.record.len() <= TLS_RECORD_HEADER_LEN {
        return vec![hello.record.to_vec()];
    }

    // lumine's fragment header: same type/version, minor byte forced to TLS 1.3.
    let header = [hello.record[0], hello.record[1], 0x04];
    let payload = &hello.record[TLS_RECORD_HEADER_LEN..];
    let relative_cut = split_position(hello);
    let left = &payload[..relative_cut];
    let right = &payload[relative_cut..];

    let records = records.min(payload.len());
    let left_records = records / 2;
    let right_records = records - left_records;

    let mut out = Vec::with_capacity(records);
    append_records(&mut out, left, left_records, &header);
    append_records(&mut out, right, right_records, &header);
    out
}

fn split_position(hello: &ClientHello<'_>) -> usize {
    let name = &hello.record[hello.sni_range.clone()];
    let absolute = match name.iter().rposition(|byte| *byte == b'.') {
        Some(index) => hello.sni_range.start + index,
        None => hello.sni_range.start + name.len() / 2,
    };
    absolute - TLS_RECORD_HEADER_LEN
}

fn append_records(out: &mut Vec<Vec<u8>>, data: &[u8], count: usize, header: &[u8; 3]) {
    if data.is_empty() || count == 0 {
        return;
    }
    let count = count.min(data.len());
    let base = data.len() / count;
    for index in 0..count {
        let start = index * base;
        let end = if index == count - 1 {
            data.len()
        } else {
            start + base
        };
        let mut record = Vec::with_capacity(TLS_RECORD_HEADER_LEN + end - start);
        record.extend_from_slice(header);
        let len = (end - start) as u16;
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(&data[start..end]);
        out.push(record);
    }
}
