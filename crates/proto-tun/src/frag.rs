//! Packets as QUIC datagrams, split when a packet doesn't fit one.
//!
//! Each datagram starts with a tag byte. [`WHOLE`] is followed by the packet.
//! [`FRAGMENT`] is followed by `id: u32` (big-endian), `index: u8`, `count: u8` and a
//! piece of the packet. Lost fragments are not resent: the inner protocol recovers as it
//! would from any lost packet, and the partial packet is dropped after a short timeout.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};

const WHOLE: u8 = 0;
const FRAGMENT: u8 = 1;
const FRAGMENT_HEADER: usize = 1 + 4 + 1 + 1;

/// Spare bytes in front of a [`Packet`], for the tag of a whole datagram.
pub const HEADROOM: usize = 1;

/// An IP packet with [`HEADROOM`] spare bytes in front of it, so it can become a whole
/// datagram without a copy. Derefs to the packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet(BytesMut);

impl Packet {
    /// Copies `packet` into a new buffer with headroom.
    pub fn copy_from(packet: &[u8]) -> Self {
        let mut buf = BytesMut::with_capacity(HEADROOM + packet.len());
        buf.put_bytes(0, HEADROOM);
        buf.put_slice(packet);
        Self(buf)
    }

    /// Wraps `buf`, whose first [`HEADROOM`] bytes are spare and the rest is the packet.
    pub fn from_headroom(buf: BytesMut) -> Self {
        assert!(buf.len() >= HEADROOM, "packet buffer without headroom");
        Self(buf)
    }

    /// The packet as one whole datagram, if that fits in `max` bytes; otherwise the
    /// packet back, for [`Fragmenter::split`].
    pub fn into_whole(mut self, max: usize) -> Result<Bytes, Packet> {
        if self.0.len() > max {
            return Err(self);
        }
        self.0[0] = WHOLE;
        Ok(self.0.freeze())
    }
}

impl std::ops::Deref for Packet {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0[HEADROOM..]
    }
}

/// Splits packets too large for one datagram into fragments.
#[derive(Debug, Default)]
pub struct Fragmenter {
    next_id: u32,
}

impl Fragmenter {
    /// Fragments carrying `packet`, each at most `max` bytes. Empty if it can't be done
    /// within 255 fragments.
    pub fn split(&mut self, packet: &[u8], max: usize) -> Vec<Bytes> {
        let Some(chunk) = max.checked_sub(FRAGMENT_HEADER).filter(|&c| c > 0) else {
            return Vec::new();
        };
        let Ok(count) = u8::try_from(packet.len().div_ceil(chunk)) else {
            return Vec::new();
        };
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        packet
            .chunks(chunk)
            .enumerate()
            .map(|(index, piece)| {
                let mut d = BytesMut::with_capacity(FRAGMENT_HEADER + piece.len());
                d.put_u8(FRAGMENT);
                d.put_u32(id);
                d.put_u8(index as u8);
                d.put_u8(count);
                d.put_slice(piece);
                d.freeze()
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    #[error("empty datagram")]
    Empty,
    #[error("unknown datagram tag {0}")]
    UnknownTag(u8),
    #[error("truncated fragment header")]
    Truncated,
    #[error("fragment index {index} out of range for count {count}")]
    BadIndex { index: u8, count: u8 },
}

/// Limits for partially received packets.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub timeout: Duration,
    pub max_pending: usize,
    pub max_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(100),
            max_pending: 64,
            max_bytes: 256 * 1024,
        }
    }
}

struct Partial {
    pieces: Vec<Option<Bytes>>,
    received: usize,
    bytes: usize,
    started: Instant,
}

/// Puts fragments back together. One per peer.
pub struct Reassembler {
    limits: Limits,
    pending: HashMap<u32, Partial>,
    bytes: usize,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl Reassembler {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            pending: HashMap::new(),
            bytes: 0,
        }
    }

    /// Takes one datagram. Returns a packet once one is complete.
    pub fn push(&mut self, datagram: Bytes, now: Instant) -> Result<Option<Bytes>, Malformed> {
        let tag = *datagram.first().ok_or(Malformed::Empty)?;
        match tag {
            WHOLE => Ok(Some(datagram.slice(1..))),
            FRAGMENT => self.push_fragment(datagram, now),
            other => Err(Malformed::UnknownTag(other)),
        }
    }

    fn push_fragment(&mut self, d: Bytes, now: Instant) -> Result<Option<Bytes>, Malformed> {
        if d.len() < FRAGMENT_HEADER {
            return Err(Malformed::Truncated);
        }
        let id = u32::from_be_bytes(d[1..5].try_into().expect("4 bytes"));
        let (index, count) = (d[5], d[6]);
        if count == 0 || index >= count {
            return Err(Malformed::BadIndex { index, count });
        }
        let piece = d.slice(FRAGMENT_HEADER..);
        self.expire(now);

        if self
            .pending
            .get(&id)
            .is_some_and(|p| p.pieces.len() != usize::from(count))
        {
            // Same id, different packet: the old one can't complete any more.
            let stale = self.pending.remove(&id).expect("just looked up");
            self.bytes -= stale.bytes;
        }
        let partial = self.pending.entry(id).or_insert_with(|| Partial {
            pieces: vec![None; usize::from(count)],
            received: 0,
            bytes: 0,
            started: now,
        });
        let slot = &mut partial.pieces[usize::from(index)];
        if slot.is_some() {
            return Ok(None);
        }
        partial.bytes += piece.len();
        partial.received += 1;
        self.bytes += piece.len();
        *slot = Some(piece);

        if partial.received == partial.pieces.len() {
            let done = self.pending.remove(&id).expect("just looked up");
            self.bytes -= done.bytes;
            let mut packet = BytesMut::with_capacity(done.bytes);
            for piece in done.pieces.into_iter().flatten() {
                packet.put(piece);
            }
            return Ok(Some(packet.freeze()));
        }
        self.enforce_limits();
        Ok(None)
    }

    fn expire(&mut self, now: Instant) {
        let timeout = self.limits.timeout;
        let mut freed = 0;
        self.pending.retain(|_, p| {
            let keep = now.duration_since(p.started) < timeout;
            if !keep {
                freed += p.bytes;
            }
            keep
        });
        self.bytes -= freed;
    }

    /// Drops the oldest partial packets until within limits.
    fn enforce_limits(&mut self) {
        while self.pending.len() > self.limits.max_pending || self.bytes > self.limits.max_bytes {
            let Some(oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, p)| p.started)
                .map(|(id, _)| *id)
            else {
                break;
            };
            let dropped = self.pending.remove(&oldest).expect("just found");
            self.bytes -= dropped.bytes;
        }
    }

    /// Partial packets currently held, for tests and status.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn reassemble(r: &mut Reassembler, datagrams: Vec<Bytes>, now: Instant) -> Option<Bytes> {
        let mut done = None;
        for d in datagrams {
            if let Some(p) = r.push(d, now).unwrap() {
                assert!(done.is_none(), "completed twice");
                done = Some(p);
            }
        }
        done
    }

    #[test]
    fn small_packet_is_one_whole_datagram() {
        let d = Packet::copy_from(&packet(100)).into_whole(1200).unwrap();
        assert_eq!(d.len(), 101);
        let mut r = Reassembler::default();
        assert_eq!(
            reassemble(&mut r, vec![d], Instant::now()).unwrap(),
            packet(100)
        );
    }

    #[test]
    fn exact_fit_is_not_fragmented() {
        assert!(Packet::copy_from(&packet(1199)).into_whole(1200).is_ok());
        let too_big = Packet::copy_from(&packet(1200))
            .into_whole(1200)
            .unwrap_err();
        assert_eq!(&*too_big, packet(1200).as_slice());
    }

    #[test]
    fn whole_datagram_reuses_the_read_buffer() {
        let mut buf = BytesMut::from(&[0xff, 1, 2, 3][..]);
        buf.reserve(64);
        let start = buf.as_ptr();
        let d = Packet::from_headroom(buf).into_whole(1200).unwrap();
        assert_eq!(d.as_ptr(), start);
        assert_eq!(&d[..], [WHOLE, 1, 2, 3]);
    }

    #[test]
    fn packet_derefs_to_its_bytes_without_headroom() {
        let p = Packet::copy_from(&[9, 8, 7]);
        assert_eq!(&*p, [9, 8, 7]);
    }

    #[test]
    fn large_packet_is_split_and_reassembled() {
        let mut f = Fragmenter::default();
        let ds = f.split(&packet(1280), 500);
        assert_eq!(ds.len(), 3);
        assert!(ds.iter().all(|d| d.len() <= 500));
        let mut r = Reassembler::default();
        assert_eq!(
            reassemble(&mut r, ds, Instant::now()).unwrap(),
            packet(1280)
        );
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn out_of_order_fragments() {
        let mut ds = Fragmenter::default().split(&packet(3000), 400);
        ds.reverse();
        ds.swap(1, 3);
        let mut r = Reassembler::default();
        assert_eq!(
            reassemble(&mut r, ds, Instant::now()).unwrap(),
            packet(3000)
        );
    }

    #[test]
    fn duplicate_fragment_is_ignored() {
        let ds = Fragmenter::default().split(&packet(1000), 400);
        let mut with_dup = ds.clone();
        with_dup.insert(1, ds[0].clone());
        let mut r = Reassembler::default();
        assert_eq!(
            reassemble(&mut r, with_dup, Instant::now()).unwrap(),
            packet(1000)
        );
    }

    #[test]
    fn lost_fragment_times_out() {
        let mut f = Fragmenter::default();
        let mut ds = f.split(&packet(1000), 400);
        ds.pop();
        let t0 = Instant::now();
        let mut r = Reassembler::default();
        assert!(reassemble(&mut r, ds, t0).is_none());
        assert_eq!(r.pending(), 1);
        // The next fragment to arrive after the timeout expires the stale one.
        let more = f.split(&packet(1000), 400);
        reassemble(
            &mut r,
            vec![more[0].clone()],
            t0 + Duration::from_millis(150),
        );
        assert_eq!(r.pending(), 1, "only the new partial remains");
    }

    #[test]
    fn interleaved_packets() {
        let mut f = Fragmenter::default();
        let a = f.split(&packet(900), 400);
        let b = f.split(&vec![7u8; 900], 400);
        let mut r = Reassembler::default();
        let now = Instant::now();
        let mut done = Vec::new();
        for (x, y) in a.into_iter().zip(b) {
            done.extend(r.push(x, now).unwrap());
            done.extend(r.push(y, now).unwrap());
        }
        assert_eq!(
            done,
            vec![Bytes::from(packet(900)), Bytes::from(vec![7u8; 900])]
        );
    }

    #[test]
    fn memory_is_bounded() {
        let limits = Limits {
            max_pending: 4,
            max_bytes: 1 << 20,
            ..Limits::default()
        };
        let mut f = Fragmenter::default();
        let mut r = Reassembler::new(limits);
        let now = Instant::now();
        for _ in 0..20 {
            let ds = f.split(&packet(1000), 400);
            r.push(ds[0].clone(), now).unwrap();
        }
        assert_eq!(r.pending(), 4);

        let limits = Limits {
            max_pending: 100,
            max_bytes: 1000,
            ..Limits::default()
        };
        let mut r = Reassembler::new(limits);
        for _ in 0..20 {
            let ds = f.split(&packet(1000), 400);
            r.push(ds[0].clone(), now).unwrap();
        }
        assert!(r.bytes <= 1000);
    }

    #[test]
    fn reused_id_with_different_count_replaces_the_stale_partial() {
        let mut r = Reassembler::default();
        let now = Instant::now();
        let mut f = Fragmenter::default();
        let first = f.split(&packet(1000), 400);
        r.push(first[0].clone(), now).unwrap();
        let mut f = Fragmenter::default(); // same id again
        let second = f.split(&packet(2000), 400);
        assert_ne!(first.len(), second.len());
        assert_eq!(reassemble(&mut r, second, now).unwrap(), packet(2000));
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn malformed_datagrams() {
        let mut r = Reassembler::default();
        let now = Instant::now();
        assert_eq!(r.push(Bytes::new(), now), Err(Malformed::Empty));
        assert_eq!(
            r.push(Bytes::from_static(&[9]), now),
            Err(Malformed::UnknownTag(9))
        );
        assert_eq!(
            r.push(Bytes::from_static(&[1, 0, 0]), now),
            Err(Malformed::Truncated)
        );
        assert_eq!(
            r.push(Bytes::from_static(&[1, 0, 0, 0, 1, 3, 3]), now),
            Err(Malformed::BadIndex { index: 3, count: 3 })
        );
        assert_eq!(
            r.push(Bytes::from_static(&[1, 0, 0, 0, 1, 0, 0]), now),
            Err(Malformed::BadIndex { index: 0, count: 0 })
        );
    }

    #[test]
    fn impossible_split_gives_nothing() {
        let mut f = Fragmenter::default();
        assert!(f.split(&packet(100), 7).is_empty());
        assert!(
            f.split(&packet(10_000), 20).is_empty(),
            "over 255 fragments"
        );
    }
}
