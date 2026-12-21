use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, bytes::PyBytesWriter};
use simd_adler32::Adler32;
use std::collections::BTreeSet;

pub type Chip = (u16, u16, u16, u16, usize);

struct Stream<'a, 'py> {
    output: &'a mut PyBytesWriter<'py>,
    pending: Vec<u8>,
    checksum: Adler32,
    blank: &'a Bound<'py, PyAny>,
}

impl Stream<'_, '_> {
    fn flush(&mut self) -> PyResult<()> {
        if !self.pending.is_empty() {
            let [lo, hi] = (self.pending.len() as u16).to_le_bytes();
            self.output.write_bytes(&[0, lo, hi, !lo, !hi])?;
            self.output.write_bytes(&self.pending)?;
            self.checksum.write(&self.pending);
            self.pending.clear();
        }
        Ok(())
    }

    fn store(&mut self, mut data: &[u8]) -> PyResult<()> {
        while !data.is_empty() {
            let remaining = usize::from(u16::MAX) - self.pending.len();
            let (head, rest) = data.split_at(remaining.min(data.len()));
            self.pending.extend_from_slice(head);
            if self.pending.len() == usize::from(u16::MAX) {
                self.flush()?;
            }
            data = rest;
        }
        Ok(())
    }

    fn gap(&mut self, len: usize) -> PyResult<()> {
        if len <= 12 {
            return self.store(&[0; 12][..len]);
        }
        self.flush()?;
        let compressed = self.blank.call1((len,))?;
        self.output
            .write_bytes(compressed.cast::<PyBytes>()?.as_bytes())?;
        let adler = self.checksum.finish();
        let a = u64::from(adler & 0xffff);
        let b = (u64::from(adler >> 16) + a * len as u64) % 65521;
        self.checksum = Adler32::from_checksum(((b << 16) | a) as u32);
        Ok(())
    }
}

pub fn encode<'py>(
    data: &[u8],
    width: u16,
    height: u16,
    chips: &[Chip],
    blank: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let stride = usize::from(width) * 4;
    let height = usize::from(height);
    let pitch = stride + 1;
    let size = pitch
        .checked_mul(height)
        .ok_or_else(|| PyValueError::new_err("PNG too large"))?;
    let mut events = vec![Vec::new(); height + 1];
    for (index, &(x, y, w, h, offset)) in chips.iter().enumerate() {
        let x = usize::from(x) * 4;
        let y = usize::from(y);
        let len = usize::from(w) * 4;
        let count = usize::from(h);
        if len == 0
            || count == 0
            || x + len > stride
            || y + count > height
            || offset > data.len()
            || count > (data.len() - offset) / len
        {
            return Err(PyValueError::new_err("invalid PNG chip"));
        }
        events[y].push(index);
        events[y + count].push(index);
    }
    let capacity = size.min(data.len().saturating_add(height));
    let capacity = capacity + 5 * capacity.div_ceil(65535) + 11;
    PyBytes::new_with_writer(blank.py(), capacity, |output| {
        let mut stream = Stream {
            output,
            pending: Vec::with_capacity(size.min(usize::from(u16::MAX))),
            checksum: Adler32::new(),
            blank,
        };
        stream.output.write_bytes(&[0x78, 1])?;
        let mut line = vec![0u8; stride];
        let mut cursor = 0;
        let mut active = BTreeSet::new();
        let mut spans = Vec::new();
        for (y, changes) in events[..height].iter().enumerate() {
            if !changes.is_empty() {
                for &index in changes {
                    if usize::from(chips[index].1) == y {
                        active.insert(index);
                    } else {
                        active.remove(&index);
                    }
                }
                spans.clear();
                for &index in &active {
                    let (x, _, w, _, _) = chips[index];
                    let left = usize::from(x) * 4;
                    spans.push((left, left + usize::from(w) * 4));
                }
                spans.sort_unstable();
                spans.dedup_by(|next, prev| {
                    if next.0 > prev.1 {
                        return false;
                    }
                    prev.1 = prev.1.max(next.1);
                    true
                });
            }
            for &index in &active {
                let (x, top, w, _, offset) = chips[index];
                let x = usize::from(x) * 4;
                let len = usize::from(w) * 4;
                let start = offset + (y - usize::from(top)) * len;
                let src = &data[start..start + len];
                let dst = &mut line[x..x + len];
                for (input, output) in src
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(dst.as_chunks_mut::<4>().0)
                {
                    let v = u32::from_le_bytes(*input);
                    *output = ((v & 0xff00_ff00) | (v.rotate_left(16) & 0x00ff_00ff)).to_le_bytes();
                }
            }
            let base = y * pitch + 1;
            for &(left, right) in &spans {
                stream.gap(base + left - cursor)?;
                stream.store(&line[left..right])?;
                cursor = base + right;
            }
        }
        stream.gap(size - cursor)?;
        stream.flush()?;
        stream.output.write_bytes(&[1, 0, 0, 255, 255])?;
        stream
            .output
            .write_bytes(&stream.checksum.finish().to_be_bytes())
    })
}
