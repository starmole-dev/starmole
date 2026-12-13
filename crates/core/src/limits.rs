//! How much a connected peer can make this machine hold. Anyone can connect to the protocols
//! that new machines use, so an accepted connection starts out with room for one small
//! request and gets more once it's known who the peer is and what it wants.
//!
//! Data nobody reads costs more memory than the window says: even a single byte can keep the
//! whole buffer it arrived in. So strangers get no more streams than their protocol reads.

use iroh::endpoint::{Connection, QuicTransportConfig, QuicTransportConfigBuilder, VarInt};

/// What may have arrived on a stranger's connection without being read yet: plenty for a
/// certificate, joining or signing in.
const STRANGER_WINDOW: VarInt = VarInt::from_u32(256 * 1024);
/// Streams a stranger may have open at once on a connection, each way, on a protocol that
/// reads them all.
const STRANGER_STREAMS: VarInt = VarInt::from_u32(8);
/// The largest message a stranger may send, see [`crate::framing::read_frame_within`]. The
/// biggest thing in one is a certificate.
pub const STRANGER_FRAME: usize = 64 * 1024;

/// How much one stream may have on its way: 335 Mbit/s at 100 ms. QUIC's default is enough
/// for 100.
const STREAM_WINDOW: VarInt = VarInt::from_u32(4 * 1024 * 1024);
/// What may have arrived on a member's connection without being read yet, on all streams
/// together. About what QUIC's defaults come to, 100 streams each way with 1.25 MB. When 64
/// streams have stopped being read and are full, the connection's others wait too.
const MEMBER_WINDOW: VarInt = VarInt::from_u32(256 * 1024 * 1024);
/// QUIC's default.
const MEMBER_STREAMS: VarInt = VarInt::from_u32(100);

/// iroh's default transport settings with a member's limits, for connections this machine
/// opens: it knows who it's calling.
pub fn dialed() -> QuicTransportConfigBuilder {
    QuicTransportConfig::builder()
        .stream_receive_window(STREAM_WINDOW)
        .receive_window(MEMBER_WINDOW)
}

/// iroh's default transport settings with a stranger's limits and one two-way stream, for
/// accepted connections.
pub fn stranger() -> QuicTransportConfigBuilder {
    dialed()
        .receive_window(STRANGER_WINDOW)
        .max_concurrent_bidi_streams(1u32.into())
        .max_concurrent_uni_streams(0u32.into())
}

/// Lets a stranger open several two-way streams at once.
pub fn allow_streams(conn: &Connection) {
    conn.set_max_concurrent_bi_streams(STRANGER_STREAMS);
}

/// Lets a stranger open several one-way streams at once.
pub fn allow_one_way_streams(conn: &Connection) {
    conn.set_max_concurrent_uni_streams(STRANGER_STREAMS);
}

/// Gives an accepted connection a member's limits, once its peer is known to be one.
pub fn allow_member(conn: &Connection) {
    conn.set_receive_window(MEMBER_WINDOW);
    conn.set_max_concurrent_bi_streams(MEMBER_STREAMS);
    conn.set_max_concurrent_uni_streams(MEMBER_STREAMS);
}
