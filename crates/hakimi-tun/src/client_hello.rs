use std::fmt;
use std::ops::Range;

pub const TLS_RECORD_HEADER_LEN: usize = 5;
pub const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
const TLS_RECORD_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_MAJOR_VERSION: u8 = 0x03;
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const SNI_EXTENSION_TYPE: u16 = 0x0000;
const ECH_EXTENSION_TYPE: u16 = 0x00fe;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    NotTls,
    Truncated,
    Malformed(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotTls => write!(f, "not a TLS ClientHello"),
            Self::Truncated => write!(f, "TLS ClientHello is incomplete"),
            Self::Malformed(reason) => write!(f, "malformed TLS ClientHello: {reason}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello<'a> {
    pub record: &'a [u8],
    pub sni: &'a str,
    /// Byte range in `record` covering only the hostname.
    pub sni_range: Range<usize>,
    pub has_ech: bool,
    pub session_id_range: Range<usize>,
    pub extensions_len_offset: usize,
    pub sni_len_offsets: [usize; 3],
    pub extension_types: Vec<u16>,
}

pub fn parse_client_hello(data: &[u8]) -> Result<ClientHello<'_>, ParseError> {
    if data.len() < TLS_RECORD_HEADER_LEN {
        return Err(ParseError::Truncated);
    }
    if data[0] != TLS_RECORD_TYPE_HANDSHAKE || data[1] != TLS_MAJOR_VERSION {
        return Err(ParseError::NotTls);
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let record_end = TLS_RECORD_HEADER_LEN
        .checked_add(record_len)
        .ok_or(ParseError::Malformed("record length overflow"))?;
    if record_end > data.len() {
        return Err(ParseError::Truncated);
    }
    let record = &data[..record_end];
    if record_len < TLS_HANDSHAKE_HEADER_LEN {
        return Err(ParseError::Malformed("handshake message too short"));
    }
    if record[TLS_RECORD_HEADER_LEN] != TLS_HANDSHAKE_TYPE_CLIENT_HELLO {
        return Err(ParseError::NotTls);
    }
    let handshake_len_offset = TLS_RECORD_HEADER_LEN + 1;
    let handshake_len = ((record[handshake_len_offset] as usize) << 16)
        | ((record[handshake_len_offset + 1] as usize) << 8)
        | record[handshake_len_offset + 2] as usize;
    let handshake_end = TLS_RECORD_HEADER_LEN
        .checked_add(TLS_HANDSHAKE_HEADER_LEN)
        .and_then(|start| start.checked_add(handshake_len))
        .ok_or(ParseError::Malformed("handshake length overflow"))?;
    if handshake_end > record_end {
        return Err(ParseError::Malformed("handshake length exceeds TLS record"));
    }
    if handshake_len < 2 + 32 + 1 {
        return Err(ParseError::Malformed("ClientHello too short"));
    }

    let mut offset = TLS_RECORD_HEADER_LEN + TLS_HANDSHAKE_HEADER_LEN + 2 + 32;
    if offset >= handshake_end {
        return Err(ParseError::Malformed("unexpected end after Random"));
    }
    let session_id_len = record[offset] as usize;
    offset += 1;
    let session_id_start = offset;
    offset = advance(offset, session_id_len, handshake_end)?;
    let session_id_range = session_id_start..offset;

    if offset + 2 > handshake_end {
        return Err(ParseError::Malformed("cannot read cipher_suites length"));
    }
    let cipher_len = u16::from_be_bytes([record[offset], record[offset + 1]]) as usize;
    offset += 2;
    offset = advance(offset, cipher_len, handshake_end)?;

    if offset >= handshake_end {
        return Err(ParseError::Malformed(
            "cannot read compression_methods length",
        ));
    }
    let compression_len = record[offset] as usize;
    offset += 1;
    offset = advance(offset, compression_len, handshake_end)?;

    if offset + 2 > handshake_end {
        return Err(ParseError::Malformed("no extensions block"));
    }
    let extensions_len_offset = offset;
    let extensions_len = u16::from_be_bytes([record[offset], record[offset + 1]]) as usize;
    offset += 2;
    let extensions_end = offset
        .checked_add(extensions_len)
        .filter(|end| *end <= handshake_end)
        .ok_or(ParseError::Malformed("extensions exceed ClientHello"))?;

    let mut sni_range: Option<Range<usize>> = None;
    let mut sni_len_offsets = [0usize; 3];
    let mut extension_types = Vec::new();
    let mut has_ech = false;
    while offset + 4 <= extensions_end {
        let ext_header = offset;
        let ext_type = u16::from_be_bytes([record[offset], record[offset + 1]]);
        let ext_len = u16::from_be_bytes([record[offset + 2], record[offset + 3]]) as usize;
        let ext_data_start = offset + 4;
        let ext_data_end = ext_data_start
            .checked_add(ext_len)
            .filter(|end| *end <= extensions_end)
            .ok_or(ParseError::Malformed("extension exceeds extensions block"))?;
        extension_types.push(ext_type);

        if ext_type == ECH_EXTENSION_TYPE {
            has_ech = true;
        }
        if ext_type == SNI_EXTENSION_TYPE {
            if sni_range.is_some() {
                return Err(ParseError::Malformed("duplicate SNI extension"));
            }
            if ext_len < 2 {
                return Err(ParseError::Malformed("SNI extension too short"));
            }
            let list_len =
                u16::from_be_bytes([record[ext_data_start], record[ext_data_start + 1]]) as usize;
            if list_len + 2 != ext_len {
                return Err(ParseError::Malformed("SNI list length mismatch"));
            }
            let mut cursor = ext_data_start + 2;
            while cursor + 3 <= ext_data_end {
                let name_type = record[cursor];
                let name_len =
                    u16::from_be_bytes([record[cursor + 1], record[cursor + 2]]) as usize;
                let name_len_offset = cursor + 1;
                cursor += 3;
                let name_end = cursor
                    .checked_add(name_len)
                    .filter(|end| *end <= ext_data_end)
                    .ok_or(ParseError::Malformed("SNI name exceeds extension"))?;
                if name_type == 0 {
                    if sni_range.is_some() {
                        return Err(ParseError::Malformed("duplicate SNI name"));
                    }
                    sni_range = Some(cursor..name_end);
                    sni_len_offsets = [ext_header + 2, ext_data_start, name_len_offset];
                }
                cursor = name_end;
            }
            if cursor != ext_data_end {
                return Err(ParseError::Malformed("trailing bytes in SNI list"));
            }
        }
        offset = ext_data_end;
    }

    let sni_range = sni_range.ok_or(ParseError::Malformed("no SNI extension"))?;
    let sni = std::str::from_utf8(&record[sni_range.clone()])
        .map_err(|_| ParseError::Malformed("SNI is not UTF-8"))?;
    Ok(ClientHello {
        record,
        sni,
        sni_range,
        has_ech,
        session_id_range,
        extensions_len_offset,
        sni_len_offsets,
        extension_types,
    })
}

fn advance(offset: usize, len: usize, end: usize) -> Result<usize, ParseError> {
    offset
        .checked_add(len)
        .filter(|next| *next <= end)
        .ok_or(ParseError::Malformed("field exceeds ClientHello"))
}
