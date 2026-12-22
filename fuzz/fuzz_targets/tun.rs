//! Datagrams from one peer: pieces of packets, in any order and at any time.
#![no_main]

use std::time::{Duration, Instant};

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use starmole_proto_tun::{frag, packet};

// Each datagram is a byte for how long after the last one it came, one for its length, and
// then itself.
fuzz_target!(|data: &[u8]| {
    let mut reassembler = frag::Reassembler::default();
    let mut now = Instant::now();
    let mut rest = data;
    while let [wait, len, left @ ..] = rest {
        now += Duration::from_millis((*wait).into());
        let (datagram, left) = left.split_at(left.len().min((*len).into()));
        rest = left;
        if let Ok(Some(whole)) = reassembler.push(Bytes::copy_from_slice(datagram), now) {
            let _ = (packet::addrs(&whole), packet::udp_src_port(&whole));
        }
        assert!(reassembler.pending() <= frag::Limits::default().max_pending);
    }
});
