use super::reassembly::{Key, Part, Reassembly};
use smoltcp::wire::Ipv6Packet;
use std::time::Instant;

const FRAGMENT: u8 = 44;

// Skip only options whose action bits allow it. Never bypass routing,
// authentication or encryption by treating their payload as transport data.
fn walk(mut next: u8, mut bytes: &[u8], before: bool) -> Option<(u8, &[u8])> {
    let mut first = before;
    while matches!(next, 0 | 60 | 43) {
        if next == 0 && !first {
            return None;
        }
        let len = (*bytes.get(1)? as usize + 1) * 8;
        let (ext, rest) = bytes.split_at_checked(len)?;
        if next == 43 {
            if !before || ext[3] != 0 {
                return None;
            }
        } else {
            let mut options = &ext[2..];
            while let Some(&kind) = options.first() {
                if kind >> 6 != 0 {
                    return None;
                }
                let n = if kind == 0 {
                    1
                } else {
                    2 + *options.get(1)? as usize
                };
                options = options.get(n..)?;
            }
        }
        next = ext[0];
        bytes = rest;
        first = false;
    }
    Some((next, bytes))
}

fn transport(next: u8, bytes: &[u8]) -> Option<(u8, &[u8])> {
    let (proto, data) = walk(next, bytes, false)?;
    let min = match proto {
        6 => ((*data.get(12)? >> 4) as usize * 4).max(20),
        17 | 58 => 8,
        _ => return None,
    };
    (data.len() >= min).then_some((proto, data))
}

impl Reassembly {
    // The downstream parsers expect transport data directly after the base
    // header. Normalize only after validating the whole first header chain.
    pub fn ipv6(&mut self, ip: &Ipv6Packet<&[u8]>, now: Instant) -> Option<Vec<u8>> {
        let (next, body) = walk(ip.next_header().into(), ip.payload(), true)?;
        let mut base = ip.as_ref()[..40].to_vec();
        let mut frame = if next == FRAGMENT {
            let (frag, bytes) = body.split_at_checked(8)?;
            let flags = u16::from_be_bytes([frag[2], frag[3]]);
            let start = (flags & !7) as usize;
            let more = flags & 1 != 0;
            let id = u32::from_be_bytes(frag[4..8].try_into().ok()?);
            let key = Key::V6(ip.src_addr(), ip.dst_addr(), id);
            base[6] = frag[0];
            if start == 0 && !more {
                // Atomic fragments never affect a matching in-flight packet.
                base.extend_from_slice(bytes);
                base
            } else {
                if start == 0 && transport(frag[0], bytes).is_none() {
                    return self.reject(key);
                }
                self.accept(
                    Part {
                        key,
                        header: &base,
                        bytes,
                        start,
                        more,
                        max_payload: 65535 - (ip.payload().len() - body.len()),
                    },
                    now,
                )?
            }
        } else {
            base[6] = next;
            base.extend_from_slice(body);
            base
        };
        let (proto, data) = transport(frame[6], &frame[40..])?;
        let len = data.len();
        let offset = frame.len() - len;
        frame.copy_within(offset.., 40);
        frame.truncate(40 + len);
        frame[6] = proto;
        frame[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        Some(frame)
    }
}

pub(super) fn emit(frame: &mut Vec<u8>, id: u32, offset: usize, len: usize, more: bool) {
    let next = frame[6];
    frame[6] = FRAGMENT;
    frame[4..6].copy_from_slice(&((len + 8) as u16).to_be_bytes());
    frame.extend_from_slice(&[next, 0]);
    frame.extend_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
    frame.extend_from_slice(&id.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn feed(
        cache: &mut Reassembly,
        now: Instant,
        offset: usize,
        more: bool,
        data: &[u8],
    ) -> Option<Vec<u8>> {
        let mut frame = vec![0; 40];
        frame[0] = 0x60;
        frame[6] = 0;
        frame[4..6].copy_from_slice(&((16 + data.len()) as u16).to_be_bytes());
        frame.extend_from_slice(&[44, 0, 0, 0, 0, 0, 0, 0]);
        frame.extend_from_slice(&[60, 0]);
        frame.extend_from_slice(&(offset as u16 | u16::from(more)).to_be_bytes());
        frame.extend_from_slice(&42u32.to_be_bytes());
        frame.extend_from_slice(data);
        cache.ipv6(&Ipv6Packet::new_checked(frame.as_slice()).unwrap(), now)
    }
    const FIRST: [u8; 16] = [17, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 0, 16, 0, 0];
    #[test]
    fn atomic_fragment_does_not_replace_pending_assembly() {
        let mut cache = Reassembly::default();
        let now = Instant::now();
        assert!(feed(&mut cache, now, 0, true, &FIRST).is_none());
        let atomic = feed(&mut cache, now, 0, false, &FIRST).unwrap();
        assert_eq!(atomic[6], 17);
        assert_eq!(&atomic[40..], &FIRST[8..]);
        let full = feed(&mut cache, now, 16, false, &[9; 8]).unwrap();
        assert_eq!(&full[48..], &[9; 8]);
        assert_eq!(&full[4..6], &[0, 16]);
    }
    #[test]
    fn malformed_chain_overlap_and_timeout() {
        let mut cache = Reassembly::default();
        let now = Instant::now();
        assert!(feed(&mut cache, now, 0, true, &FIRST[..8]).is_none());
        assert!(feed(&mut cache, now, 0, true, &FIRST).is_none());
        assert!(feed(&mut cache, now, 8, false, &[0; 16]).is_none());
        assert_eq!(cache.stats.rejected, 2);
        assert!(feed(&mut cache, now, 0, true, &FIRST).is_none());
        assert!(feed(
            &mut cache,
            now + Duration::from_secs(60),
            16,
            false,
            &[9; 8]
        )
        .is_none());
        assert_eq!(cache.stats.expired, 1);
    }
}
