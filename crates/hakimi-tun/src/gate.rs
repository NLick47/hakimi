//! Buffer the first TCP bytes until a complete ClientHello record arrives,
//! then fragment it and preserve any trailing bytes.

use super::client_hello::{parse_client_hello, ParseError};
use super::fragment::split_client_hello;

/// A larger first record is forwarded untouched instead of buffering forever.
const MAX_FIRST_RECORD: usize = 64 * 1024;

#[derive(Debug)]
pub enum GateResult {
    /// Call `feed` again with more data.
    NeedMore,
    /// Not fragmentable; forward these bytes as-is.
    PassThrough(Vec<u8>),
    /// `trailing` must be forwarded after all `records`.
    Fragmented {
        sni: String,
        records: Vec<Vec<u8>>,
        /// The first record exactly as it arrived.
        whole: Vec<u8>,
        trailing: Vec<u8>,
    },
}

pub struct ClientHelloGate {
    buf: Vec<u8>,
    done: bool,
    records: usize,
}

impl ClientHelloGate {
    pub fn new(records: usize) -> Self {
        Self {
            buf: Vec::new(),
            done: false,
            records,
        }
    }

    #[cfg(test)]
    pub fn is_done(&self) -> bool {
        self.done
    }

    pub fn feed(&mut self, data: &[u8]) -> GateResult {
        if self.done {
            return GateResult::PassThrough(data.to_vec());
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() < 5 {
            return GateResult::NeedMore;
        }
        if self.buf[0] != 0x16 || self.buf[1] != 0x03 {
            return self.passthrough_all();
        }
        let record_len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        if record_len > MAX_FIRST_RECORD {
            return self.passthrough_all();
        }
        let need = 5 + record_len;
        if self.buf.len() < need {
            return GateResult::NeedMore;
        }

        let first = &self.buf[..need];
        match parse_client_hello(first) {
            Ok(hello) => {
                let sni = hello.sni.to_string();
                let records = split_client_hello(&hello, self.records);
                let whole = first.to_vec();
                let trailing = self.buf[need..].to_vec();
                self.done = true;
                GateResult::Fragmented {
                    sni,
                    records,
                    whole,
                    trailing,
                }
            }
            Err(ParseError::NotTls) | Err(ParseError::Malformed(_)) => self.passthrough_all(),
            Err(ParseError::Truncated) => GateResult::NeedMore,
        }
    }

    fn passthrough_all(&mut self) -> GateResult {
        self.done = true;
        GateResult::PassThrough(std::mem::take(&mut self.buf))
    }
}
