use super::reassembly::{Key, Part, Reassembly};
use smoltcp::wire::Ipv4Packet;
use std::time::Instant;

impl Reassembly {
    pub fn push(&mut self, ip: &Ipv4Packet<&[u8]>, now: Instant) -> Option<Vec<u8>> {
        let key = Key::V4(
            ip.src_addr(),
            ip.dst_addr(),
            ip.next_header().into(),
            ip.ident(),
        );
        if !ip.verify_checksum() {
            return None;
        }
        if ip.dont_frag() {
            return self.reject(key);
        }
        let start = ip.frag_offset() as usize;
        let header = &ip.as_ref()[..ip.header_len() as usize];
        let mut frame = self.accept(
            Part {
                key,
                header,
                bytes: ip.payload(),
                start,
                more: ip.more_frags(),
                max_payload: 65535 - if start == 0 { header.len() } else { 20 },
            },
            now,
        )?;
        let len = frame.len();
        let mut p = Ipv4Packet::new_unchecked(&mut frame);
        p.set_total_len(len as u16);
        p.set_more_frags(false);
        p.fill_checksum();
        Some(frame)
    }
}

pub(super) fn emit(frame: &mut [u8], id: u16, offset: usize, len: usize, more: bool) {
    let mut p = Ipv4Packet::new_unchecked(frame);
    p.set_total_len((20 + len) as u16);
    p.set_ident(id);
    p.set_dont_frag(false);
    p.set_more_frags(more);
    p.set_frag_offset(offset as u16);
    p.fill_checksum();
}

#[cfg(test)]
mod tests {
    use super::super::reassembly::LIMIT;
    use super::*;

    fn frame(id: u16, offset: u16, more: bool) -> Vec<u8> {
        let mut bytes = vec![0; 36];
        let mut p = Ipv4Packet::new_unchecked(&mut bytes);
        p.set_version(4);
        p.set_header_len(20);
        p.set_total_len(36);
        p.set_ident(id);
        p.set_frag_offset(offset);
        p.set_more_frags(more);
        p.fill_checksum();
        bytes
    }

    #[test]
    fn overlap_discards_assembly_and_expiry_frees_capacity() {
        let mut cache = Reassembly::default();
        let now = Instant::now();
        let push = |c: &mut Reassembly, id, offset, more, t| {
            let bytes = frame(id, offset, more);
            c.push(&Ipv4Packet::new_checked(bytes.as_slice()).unwrap(), t)
        };
        assert!(push(&mut cache, 0, 0, true, now).is_none());
        assert!(push(&mut cache, 0, 8, false, now).is_none());
        assert!(cache.entries.is_empty());
        for id in 0..=LIMIT {
            assert!(push(&mut cache, id as u16, 0, true, now).is_none());
        }
        assert_eq!(cache.entries.len(), LIMIT);
        assert!(push(
            &mut cache,
            0,
            16,
            false,
            now + std::time::Duration::from_secs(30)
        )
        .is_none());
        assert_eq!(cache.entries.len(), 1);
        assert!(push(
            &mut cache,
            0,
            0,
            true,
            now + std::time::Duration::from_secs(30)
        )
        .is_some());
    }
}
