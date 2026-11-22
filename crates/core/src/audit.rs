//! Events about who connected and what they did, for the connection log.
//!
//! They're ordinary tracing events with [`TARGET`] as their target, an `event` field naming
//! what happened, and a `peer` field with the full node id where there is a peer. The daemon
//! writes them to `connections.log`; they also show in the daemon's own log.
//!
//! | `event` | Other fields |
//! |---|---|
//! | `rejected` | |
//! | `shell.denied`, `exec.denied` | |
//! | `shell.start`, `exec.start` | `user`, `command` |
//! | `shell.end`, `exec.end` | `code` |
//! | `forward.denied` | `target` |
//! | `forward.open` | `target` |
//! | `forward.close` | `target`, `up`, `down` |
//! | `tun.denied` | |
//! | `service.denied` | `service` |
//! | `service.open` | `service` |
//! | `service.close` | `service`, `up`, `down` |
//! | `enroll.issued` | `name` |
//! | `enroll.refused` | `reason` |
//! | `exchange.issued` | `kind`, `name` |
//! | `exchange.refused` | `kind`, `reason` |
//! | `policy.would_refuse` | `cap`, `from` |

/// The tracing target of connection log events.
pub const TARGET: &str = "starmole::audit";
