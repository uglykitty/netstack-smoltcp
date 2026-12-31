use smoltcp::wire::{Ipv4Address, Ipv6Address};
use std::{
    collections::{BTreeMap, HashMap},
    time::{Duration, Instant},
};

pub(super) const LIMIT: usize = 64;
const MAX_PARTS: usize = 1024;

#[derive(Debug, Clone, Copy, Default)]
pub struct FragmentStats {
    pub reassembled: u64,
    pub expired: u64,
    pub rejected: u64,
    pub fragmented: u64,
}

#[derive(Hash, PartialEq, Eq, Clone, Copy)]
pub(super) enum Key {
    V4(Ipv4Address, Ipv4Address, u8, u16),
    V6(Ipv6Address, Ipv6Address, u32),
}

pub(super) struct Part<'a> {
    pub key: Key,
    pub header: &'a [u8],
    pub bytes: &'a [u8],
    pub start: usize,
    pub more: bool,
    pub max_payload: usize,
}

#[derive(Default)]
pub(crate) struct Reassembly {
    pub stats: FragmentStats,
    pub(super) entries: HashMap<Key, Assembly>,
}

pub(super) struct Assembly {
    expires: Instant,
    header: Vec<u8>,
    parts: BTreeMap<usize, Vec<u8>>,
    received: usize,
    total: Option<usize>,
    max_payload: usize,
}

impl Reassembly {
    pub(super) fn reject(&mut self, key: Key) -> Option<Vec<u8>> {
        self.entries.remove(&key);
        self.stats.rejected += 1;
        tracing::trace!("discarding invalid or excess IP fragments");
        None
    }

    pub(super) fn accept(&mut self, part: Part<'_>, now: Instant) -> Option<Vec<u8>> {
        let key = part.key;
        let before = self.entries.len();
        self.entries.retain(|_, a| now < a.expires);
        self.stats.expired += (before - self.entries.len()) as u64;
        if self.entries.len() == LIMIT && !self.entries.contains_key(&key) {
            return self.reject(key);
        }
        let ttl = match key {
            Key::V4(..) => 30,
            Key::V6(..) => 60,
        };
        let a = self.entries.entry(key).or_insert_with(|| Assembly {
            expires: now + Duration::from_secs(ttl),
            header: Vec::new(),
            parts: BTreeMap::new(),
            received: 0,
            total: None,
            max_payload: u16::MAX as usize,
        });
        match a.insert(part) {
            Ok(false) => None,
            Err(()) => self.reject(key),
            Ok(true) => {
                let a = self.entries.remove(&key)?;
                let mut frame = a.header;
                frame.reserve(a.received);
                for part in a.parts.into_values() {
                    frame.extend(part);
                }
                self.stats.reassembled += 1;
                tracing::trace!(bytes = frame.len(), "IP packet reassembled");
                Some(frame)
            }
        }
    }
}

impl Assembly {
    fn insert(&mut self, part: Part<'_>) -> Result<bool, ()> {
        let Part {
            start,
            more,
            bytes,
            header,
            max_payload,
            ..
        } = part;
        let end = start + bytes.len();
        if bytes.is_empty() || (more && !bytes.len().is_multiple_of(8)) {
            return Err(());
        }
        if let Some(old) = self.parts.get(&start) {
            return if old == bytes && more != (self.total == Some(end)) {
                Ok(false)
            } else {
                Err(())
            };
        }
        self.max_payload = self.max_payload.min(max_payload);
        let max_end = self.parts.last_key_value().map_or(0, |(s, b)| s + b.len());
        // Disjoint ranges and a unique final fragment make byte count sufficient.
        if self.parts.len() >= MAX_PARTS
            || end.max(max_end) > self.max_payload
            || self
                .parts
                .range(..end)
                .next_back()
                .is_some_and(|(s, b)| s + b.len() > start)
            || self.total.is_some_and(|n| !more || end >= n)
            || (!more && end <= max_end)
        {
            return Err(());
        }
        if start == 0 {
            self.header = header.to_vec();
        }
        if !more {
            self.total = Some(end);
        }
        self.received += bytes.len();
        self.parts.insert(start, bytes.to_vec());
        Ok(self.total == Some(self.received))
    }
}
