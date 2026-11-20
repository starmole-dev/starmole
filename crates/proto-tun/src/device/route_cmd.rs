//! Kernel routes through route(8), on macOS. Needs root.

use std::sync::Arc;

use ipnet::IpNet;
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::engine::{RouteEvent, RouteHook};

/// Adds and removes routes through the interface named `device`, in order.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(super) fn kernel_routes(device: String) -> RouteHook {
    let (tx, mut rx) = mpsc::unbounded_channel::<RouteEvent>();
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let output = Command::new("/sbin/route")
                .args(route_args(&event, &device))
                .output()
                .await;
            match output {
                Ok(out) if out.status.success() => tracing::info!(?event, "kernel route updated"),
                Ok(out) => tracing::warn!(
                    ?event,
                    "kernel route not updated: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                Err(e) => tracing::warn!(?event, "kernel route not updated: {e}"),
            }
        }
    });
    Arc::new(move |event| {
        let _ = tx.send(event);
    })
}

fn route_args(event: &RouteEvent, device: &str) -> Vec<String> {
    let (verb, net) = match event {
        RouteEvent::Added(net) => ("add", net),
        RouteEvent::Removed(net) => ("delete", net),
    };
    let family = match net {
        IpNet::V4(_) => "-net",
        IpNet::V6(_) => "-inet6",
    };
    [
        "-n",
        verb,
        family,
        &net.trunc().to_string(),
        "-interface",
        device,
    ]
    .map(String::from)
    .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_commands() {
        let added = RouteEvent::Added("192.168.77.9/24".parse().unwrap());
        assert_eq!(
            route_args(&added, "utun5"),
            [
                "-n",
                "add",
                "-net",
                "192.168.77.0/24",
                "-interface",
                "utun5"
            ]
        );
        let removed = RouteEvent::Removed("fd00:1::/48".parse().unwrap());
        assert_eq!(
            route_args(&removed, "utun5"),
            [
                "-n",
                "delete",
                "-inet6",
                "fd00:1::/48",
                "-interface",
                "utun5"
            ]
        );
    }
}
