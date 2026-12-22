//! Reaching a machine that nothing but its own earlier connection says how to find.

mod common;

use std::time::Duration;

use common::{Net, Setup, exec_on, introduce, spawn};

/// How long iroh keeps a peer's addresses once its last connection closed, and some.
const FORGOTTEN: Duration = Duration::from_secs(75);

/// Whether home, with `lookup` as its `address_lookup`, still finds a machine that synced
/// with it once iroh has forgotten where that came from.
async fn found_later(lookup: bool) -> anyhow::Result<Vec<u8>> {
    let net = Net::new();
    let home = spawn(Setup {
        config: format!(
            "[network]\nid = \"{}\"\naddress_lookup = {lookup}\n",
            net.id
        ),
        cert: Some(&|k| net.sign_named(k, "home", &[], 3_600)),
        ..Setup::default()
    })
    .await;
    let vega = spawn(Setup {
        config: format!(
            "[network]\nid = \"{}\"\nissuer = \"{}\"\n[[allow]]\nfrom = [\"name:home\"]\n\
             caps = [\"exec\"]\n",
            net.id,
            home.id()
        ),
        cert: Some(&|k| net.sign_named(k, "vega", &[], 3_600)),
        ..Setup::default()
    })
    .await;
    // Only vega knows where the other is. It syncs with its issuer by itself, then is quiet.
    introduce(&vega, &home);
    tokio::time::sleep(FORGOTTEN).await;
    exec_on(&home, "vega").await
}

#[tokio::test]
async fn a_machine_that_connected_is_found_later_without_lookup() {
    let (off, on) = tokio::join!(found_later(false), found_later(true));
    assert_eq!(off.unwrap(), b"hi\n");
    // Lookup knows better than an address that may be somebody else's by now.
    let err = format!("{:#}", on.unwrap_err());
    assert!(err.contains("No addressing information"), "{err}");
}
