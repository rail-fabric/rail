// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Strict RFC 8949 core deterministic CBOR subset: definite lengths, preferred
//! shortest encodings, sorted unique map keys enforced by callers, major 7
//! limited to null, no trailing bytes.

use crate::SdkError;

fn malformed(detail: &str) -> SdkError {
    SdkError::new("MALFORMED", detail)
}

/// Appends a CBOR head with preferred shortest integer encoding.
pub fn write_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | val as u8);
    } else if val <= 0xff {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

pub fn write_uint(out: &mut Vec<u8>, v: u64) {
    write_head(out, 0, v);
}

pub fn write_int(out: &mut Vec<u8>, v: i64) {
    if v >= 0 {
        write_head(out, 0, v as u64);
    } else {
        write_head(out, 1, (-1i64 - v) as u64);
    }
}

pub fn write_bstr(out: &mut Vec<u8>, data: &[u8]) {
    write_head(out, 2, data.len() as u64);
    out.extend_from_slice(data);
}

pub fn write_tstr(out: &mut Vec<u8>, s: &str) {
    write_head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

pub fn write_array_header(out: &mut Vec<u8>, n: u64) {
    write_head(out, 4, n);
}

pub fn write_map_header(out: &mut Vec<u8>, n: u64) {
    write_head(out, 5, n);
}

pub fn write_tag(out: &mut Vec<u8>, tag: u64) {
    write_head(out, 6, tag);
}

pub fn write_null(out: &mut Vec<u8>) {
    out.push(0xf6);
}

/// Strict decoder over a byte slice.
pub struct Decoder<'a> {
    b: &'a [u8],
    off: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Decoder { b, off: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.off)
    }

    fn read_head(&mut self) -> Result<(u8, u64), SdkError> {
        if self.off >= self.b.len() {
            return Err(malformed("cbor truncated"));
        }
        let ib = self.b[self.off];
        self.off += 1;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        let val: u64 = match ai {
            0..=23 => ai as u64,
            24 => {
                if self.remaining() < 1 {
                    return Err(malformed("cbor truncated uint8"));
                }
                let v = self.b[self.off] as u64;
                self.off += 1;
                if v < 24 {
                    return Err(malformed("cbor non-preferred integer"));
                }
                v
            }
            25 => {
                if self.remaining() < 2 {
                    return Err(malformed("cbor truncated uint16"));
                }
                let v = u16::from_be_bytes([self.b[self.off], self.b[self.off + 1]]) as u64;
                self.off += 2;
                if v <= 0xff {
                    return Err(malformed("cbor non-preferred integer"));
                }
                v
            }
            26 => {
                if self.remaining() < 4 {
                    return Err(malformed("cbor truncated uint32"));
                }
                let v = u32::from_be_bytes([
                    self.b[self.off],
                    self.b[self.off + 1],
                    self.b[self.off + 2],
                    self.b[self.off + 3],
                ]) as u64;
                self.off += 4;
                if v <= 0xffff {
                    return Err(malformed("cbor non-preferred integer"));
                }
                v
            }
            27 => {
                if self.remaining() < 8 {
                    return Err(malformed("cbor truncated uint64"));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&self.b[self.off..self.off + 8]);
                self.off += 8;
                let v = u64::from_be_bytes(arr);
                if v <= 0xffff_ffff {
                    return Err(malformed("cbor non-preferred integer"));
                }
                v
            }
            _ => return Err(malformed("cbor indefinite or reserved additional info")),
        };
        if major == 7 && val != 22 {
            return Err(malformed("cbor simple or float item forbidden"));
        }
        Ok((major, val))
    }

    pub fn uint(&mut self) -> Result<u64, SdkError> {
        let (major, val) = self.read_head()?;
        if major != 0 {
            return Err(malformed("cbor expected uint"));
        }
        Ok(val)
    }

    pub fn int(&mut self) -> Result<i64, SdkError> {
        let (major, val) = self.read_head()?;
        match major {
            0 => {
                if val > i64::MAX as u64 {
                    Err(malformed("cbor int overflow"))
                } else {
                    Ok(val as i64)
                }
            }
            1 => {
                if val > i64::MAX as u64 {
                    Err(malformed("cbor negint overflow"))
                } else {
                    Ok(-1 - val as i64)
                }
            }
            _ => Err(malformed("cbor expected int")),
        }
    }

    pub fn bstr(&mut self, max_len: usize) -> Result<Vec<u8>, SdkError> {
        let (major, val) = self.read_head()?;
        if major != 2 {
            return Err(malformed("cbor expected bstr"));
        }
        if val > max_len as u64 || val > self.remaining() as u64 {
            return Err(malformed("cbor bstr length invalid"));
        }
        let n = val as usize;
        let out = self.b[self.off..self.off + n].to_vec();
        self.off += n;
        Ok(out)
    }

    pub fn text(&mut self, max_len: usize) -> Result<String, SdkError> {
        let (major, val) = self.read_head()?;
        if major != 3 {
            return Err(malformed("cbor expected tstr"));
        }
        if val > max_len as u64 || val > self.remaining() as u64 {
            return Err(malformed("cbor tstr length invalid"));
        }
        let n = val as usize;
        let raw = &self.b[self.off..self.off + n];
        self.off += n;
        let s = std::str::from_utf8(raw).map_err(|_| malformed("cbor tstr invalid utf8"))?;
        Ok(s.to_string())
    }

    pub fn array_len(&mut self, max: usize) -> Result<usize, SdkError> {
        let (major, val) = self.read_head()?;
        if major != 4 {
            return Err(malformed("cbor expected array"));
        }
        if val > max as u64 || val > self.remaining() as u64 {
            return Err(malformed("cbor array length invalid"));
        }
        Ok(val as usize)
    }

    pub fn map_len(&mut self, max: usize) -> Result<usize, SdkError> {
        let (major, val) = self.read_head()?;
        if major != 5 {
            return Err(malformed("cbor expected map"));
        }
        if val > max as u64 || val > (self.remaining() / 2) as u64 {
            return Err(malformed("cbor map length invalid"));
        }
        Ok(val as usize)
    }

    pub fn tag(&mut self, expected: u64) -> Result<(), SdkError> {
        let (major, val) = self.read_head()?;
        if major != 6 || val != expected {
            return Err(malformed("cbor tag mismatch"));
        }
        Ok(())
    }

    pub fn null(&mut self) -> Result<(), SdkError> {
        let (major, val) = self.read_head()?;
        if major != 7 || val != 22 {
            return Err(malformed("cbor expected null"));
        }
        Ok(())
    }

    pub fn finish(&self) -> Result<(), SdkError> {
        if self.off != self.b.len() {
            return Err(malformed("cbor trailing bytes"));
        }
        Ok(())
    }
}
