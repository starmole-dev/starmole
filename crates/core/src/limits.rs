//! How much a connected peer can make this machine hold. Anyone can connect to the protocols
//! that new machines use, so an accepted connection starts out with room for one small
//! request. It gets more where one of this machine's rules lets the peer do something that
//! needs it, out of a budget all of the peer's connections share.
//!
//! Data nobody reads costs more memory than the window says: even a single byte can keep the
//! whole buffer it arrived in. So strangers get no more streams than their protocol reads.

use iroh::endpoint::{Connection, QuicTransportConfig, QuicTransportConfigBuilder, VarInt};

/// What may have arrived on a stranger's connection without being read yet: plenty for a
/// certificate, joining or signing in.
const STRANGER_ROOM: u32 = 256 * 1024;
/// Streams a stranger may have open at once on a connection, each way, on a protocol that
/// reads them all.
const STRANGER_STREAMS: VarInt = VarInt::from_u32(8);
/// The largest message a stranger may send, see [`crate::framing::read_frame_within`]. The
/// biggest thing in one is a certificate.
pub const STRANGER_FRAME: usize = 64 * 1024;

/// How much one stream may have on its way: 335 Mbit/s at 100 ms. QUIC's default is enough
/// for 100.
const STREAM_ROOM: u32 = 4 * 1024 * 1024;
/// What may have arrived on a connection this machine opened without being read yet, on all
/// streams together. About what QUIC's defaults come to, 100 streams each way with 1.25 MB.
/// When 64 streams have stopped being read and are full, the connection's others wait too.
const DIALED_WINDOW: VarInt = VarInt::from_u32(256 * 1024 * 1024);
/// The same for all the connections a member opened here, together.
const MEMBER_BUDGET: u32 = 256 * 1024 * 1024;
/// What this machine may have sent on a connection that somebody else opened without the other
/// side saying it arrived. As much as one stream.
const UNCONFIRMED: u64 = STREAM_ROOM as u64;
/// Connections a member may have open here. It needs one per protocol, and a few more while
/// old ones that lost their network run out.
pub const MEMBER_CONNECTIONS: usize = 32;
/// What datagrams may take up where nobody reads them. QUIC drops the oldest ones above it. They
/// can't be turned off, as that would also keep this machine from sending one to check that the
/// peer is still there.
const UNREAD_DATAGRAMS: usize = 1024;
/// QUIC's default.
const MEMBER_STREAMS: VarInt = VarInt::from_u32(100);

/// iroh's default transport settings with plenty of room, for connections this machine opens
/// to use something there.
pub fn dialed() -> QuicTransportConfigBuilder {
    QuicTransportConfig::builder()
        .stream_receive_window(STREAM_ROOM.into())
        .receive_window(DIALED_WINDOW)
}

/// For connections this machine opens to a protocol where only it opens streams, and nobody
/// reads datagrams.
pub fn only_mine(config: QuicTransportConfigBuilder) -> QuicTransportConfigBuilder {
    config
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(Some(UNREAD_DATAGRAMS))
}

/// iroh's default transport settings with a stranger's limits and one two-way stream, for
/// accepted connections.
pub fn stranger() -> QuicTransportConfigBuilder {
    dialed()
        .receive_window(STRANGER_ROOM.into())
        .send_window(UNCONFIRMED)
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
}

/// Lets a peer open several two-way streams at once, without more room for what's in them.
pub fn allow_streams(conn: &Connection) {
    conn.set_max_concurrent_bi_streams(STRANGER_STREAMS);
}

/// As [`allow_streams`], for one-way streams.
pub fn allow_one_way_streams(conn: &Connection) {
    conn.set_max_concurrent_uni_streams(STRANGER_STREAMS);
}

/// Gives an accepted connection, whose peer may do something with it, half of what's left of
/// the peer's budget. Its other connections have `taken` the rest. Returns what it got.
///
/// So the first gets the most, and there's always some for the next.
pub fn allow_member(conn: &Connection, taken: u32) -> u32 {
    let window = member_window(taken);
    conn.set_receive_window(window.into());
    conn.set_max_concurrent_bi_streams(MEMBER_STREAMS);
    conn.set_max_concurrent_uni_streams(MEMBER_STREAMS);
    window
}

fn member_window(taken: u32) -> u32 {
    (MEMBER_BUDGET.saturating_sub(taken) / 2).max(STRANGER_ROOM)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_members_connections_share_one_budget() {
        let mut taken = 0;
        let windows: Vec<u32> = (0..MEMBER_CONNECTIONS)
            .map(|_| {
                let window = member_window(taken);
                taken += window;
                window
            })
            .collect();
        assert_eq!(windows[0], MEMBER_BUDGET / 2);
        // One for each protocol that needs it has room for a few full streams.
        assert!(windows[3] >= 4 * STREAM_ROOM, "{windows:?}");
        assert!(taken < MEMBER_BUDGET + MEMBER_BUDGET / 16, "{taken}");
    }
}
