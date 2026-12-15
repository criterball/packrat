// SPDX-License-Identifier: GPL-3.0-or-later
//! Reading ".Z" files (the old Unix `compress` program: LZW, 9…16-bit codes). Extract only.
//!
//! Format: 0x1F 0x9D, a flags byte (low 5 bits = largest code width, 0x80 = "block mode": code
//! 256 clears the table), then codes packed least-significant bit first. Codes come in groups of
//! eight; when the code width grows or the table is cleared, `compress` skips to the end of the
//! current group — every reader has to copy that quirk (as gzip's unlzw.c does).

use std::io::{self, Read};

const CLEAR: usize = 256;

pub(crate) struct ZReader {
    data: Vec<u8>,
    /// Bit position of the next code, and where the current group-of-eight segment started.
    pos: usize,
    seg: usize,
    bits: u32,
    max_bits: u32,
    block_mode: bool,
    max_code: usize,
    free: usize,
    prefix: Vec<u16>,
    suffix: Vec<u8>,
    old: Option<usize>,
    fin: u8,
    out: Vec<u8>,
    out_at: usize,
    done: bool,
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!(".Z file: {m}"))
}

impl ZReader {
    /// Reads all of the (compressed) input at once; the output is produced as it is read.
    pub(crate) fn new<R: Read>(mut r: R) -> io::Result<ZReader> {
        let mut data = Vec::new();
        r.read_to_end(&mut data)?;
        if data.len() < 3 || data[0] != 0x1F || data[1] != 0x9D {
            return Err(bad("not a compress (.Z) file"));
        }
        let max_bits = (data[2] & 0x1F) as u32;
        if !(9..=16).contains(&max_bits) {
            return Err(bad("unsupported code width"));
        }
        let block_mode = data[2] & 0x80 != 0;
        Ok(ZReader {
            data,
            pos: 3 * 8,
            seg: 3 * 8,
            bits: 9,
            max_bits,
            block_mode,
            max_code: (1 << 9) - 1,
            free: if block_mode { 257 } else { 256 },
            prefix: vec![0; 1 << 16],
            suffix: (0..=255u8).chain(std::iter::repeat_n(0, (1 << 16) - 256)).collect(),
            old: None,
            fin: 0,
            out: Vec::with_capacity(1 << 16),
            out_at: 0,
            done: false,
        })
    }

    /// Skip to the end of the current group of eight codes (relative to the segment start).
    fn align(&mut self) {
        let group = self.bits as usize * 8;
        let rel = self.pos - self.seg;
        self.pos = self.seg + rel.div_ceil(group) * group;
        self.seg = self.pos;
    }

    fn next_code(&mut self) -> Option<usize> {
        let n = self.bits as usize;
        if self.pos + n > self.data.len() * 8 {
            return None;
        }
        let mut v = 0usize;
        let mut got = 0;
        while got < n {
            let byte = self.data[(self.pos + got) / 8] as usize;
            let off = (self.pos + got) % 8;
            let take = (8 - off).min(n - got);
            v |= ((byte >> off) & ((1 << take) - 1)) << got;
            got += take;
        }
        self.pos += n;
        Some(v)
    }

    /// Decode codes until some output is ready (or the end).
    fn fill(&mut self) -> io::Result<()> {
        let max_max = 1usize << self.max_bits;
        let mut stack: Vec<u8> = Vec::new();
        while self.out.len() < (1 << 15) && !self.done {
            if self.free > self.max_code && self.bits < self.max_bits {
                self.align();
                self.bits += 1;
                self.max_code = if self.bits == self.max_bits { max_max } else { (1 << self.bits) - 1 };
            }
            let Some(code) = self.next_code() else {
                self.done = true;
                break;
            };
            let Some(old) = self.old else {
                if code > 255 {
                    return Err(bad("damaged (first code)"));
                }
                self.fin = code as u8;
                self.old = Some(code);
                self.out.push(code as u8);
                continue;
            };
            if code == CLEAR && self.block_mode {
                self.prefix[..256].fill(0);
                self.free = 256;
                self.align();
                self.bits = 9;
                self.max_code = (1 << 9) - 1;
                continue;
            }
            let incode = code;
            let mut c = code;
            stack.clear();
            if c >= self.free {
                if c > self.free {
                    return Err(bad("damaged (unknown code)"));
                }
                stack.push(self.fin);
                c = old;
            }
            while c >= 256 {
                stack.push(self.suffix[c]);
                c = self.prefix[c] as usize;
            }
            self.fin = c as u8;
            stack.push(self.fin);
            self.out.extend(stack.iter().rev());
            if self.free < max_max {
                self.prefix[self.free] = old as u16;
                self.suffix[self.free] = self.fin;
                self.free += 1;
            }
            self.old = Some(incode);
        }
        Ok(())
    }
}

impl Read for ZReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.out_at >= self.out.len() {
            self.out.clear();
            self.out_at = 0;
            self.fill()?;
            if self.out.is_empty() {
                return Ok(0);
            }
        }
        let n = buf.len().min(self.out.len() - self.out_at);
        buf[..n].copy_from_slice(&self.out[self.out_at..self.out_at + n]);
        self.out_at += n;
        Ok(n)
    }
}
