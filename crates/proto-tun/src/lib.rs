//! `starmole/tun/1`: IP packets between peers' tun devices, as QUIC datagrams.

pub mod device;
pub mod engine;
pub mod frag;
pub mod packet;
pub mod routes;

use std::fmt;
use std::sync::{Arc, Mutex};

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};

use crate::engine::Engine;

pub const ALPN: &[u8] = b"starmole/tun/1";

/// Accepts `starmole/tun/1` connections for whichever [`Engine`] is running, if any.
#[derive(Clone, Default)]
pub struct TunServer {
    engine: Arc<Mutex<Option<Arc<Engine>>>>,
}

impl TunServer {
    /// Sets the running engine, or `None` when the device is down.
    pub fn set(&self, engine: Option<Arc<Engine>>) {
        *self.engine.lock().expect("engine lock") = engine;
    }

    pub fn engine(&self) -> Option<Arc<Engine>> {
        self.engine.lock().expect("engine lock").clone()
    }
}

impl fmt::Debug for TunServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunServer")
            .field("up", &self.engine().is_some())
            .finish()
    }
}

impl ProtocolHandler for TunServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        match self.engine() {
            Some(engine) => {
                engine.register(conn.clone());
                conn.closed().await;
            }
            None => conn.close(0u32.into(), b"tun down"),
        }
        Ok(())
    }
}
