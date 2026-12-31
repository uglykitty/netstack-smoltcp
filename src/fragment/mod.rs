//! Reassemble before transport dispatch. Only fragment UDP generated locally.
mod ipv4;
mod ipv6;
mod reassembly;
pub use reassembly::FragmentStats;
pub(crate) use reassembly::Reassembly;

pub(crate) struct Fragments {
    frame: Vec<u8>,
    offset: usize,
    id: u32,
    chunk: usize,
    ipv6: bool,
}

impl Fragments {
    pub fn new(frame: Vec<u8>, mtu: usize, id: u32) -> Self {
        let ipv6 = frame[0] >> 4 == 6;
        let chunk = (mtu - if ipv6 { 48 } else { 20 }) & !7;
        Self {
            frame,
            offset: 0,
            id,
            chunk,
            ipv6,
        }
    }
}

impl Iterator for Fragments {
    type Item = Vec<u8>;
    fn next(&mut self) -> Option<Vec<u8>> {
        let header = if self.ipv6 { 40 } else { 20 };
        let payload = &self.frame[header..];
        if self.offset == payload.len() {
            return None;
        }
        let end = (self.offset + self.chunk).min(payload.len());
        let more = end < payload.len();
        let mut frame = Vec::with_capacity(header + 8 + end - self.offset);
        frame.extend_from_slice(&self.frame[..header]);
        if self.ipv6 {
            ipv6::emit(&mut frame, self.id, self.offset, end - self.offset, more);
        } else {
            ipv4::emit(
                &mut frame,
                self.id as u16,
                self.offset,
                end - self.offset,
                more,
            );
        }
        frame.extend_from_slice(&payload[self.offset..end]);
        self.offset = end;
        Some(frame)
    }
}
