//! How far news gets in a network where everyone knew the same: to every machine that's on,
//! soon, and not only to a few until the next round minutes later.

use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::MemoryLookup;
use iroh::protocol::Router;
use iroh::{EndpointId, SecretKey};
use starmole_core::cert::{
    self, Cert, CertBody, Chain, Claims, Member, RevocationBody, RevocationList, Revoked,
};
use starmole_core::identity::Credential;
use starmole_core::membership::{ALPN, Membership, SYNC_ALPN, SyncHandler, SyncTask};
use starmole_core::network::NetworkId;
use starmole_core::testing::{bind_with, loopback_addr};

const MACHINES: usize = 20;
/// Far less than the time between sync rounds.
const SOON: Duration = Duration::from_secs(30);

struct Net {
    key: SecretKey,
    id: NetworkId,
    lookup: MemoryLookup,
}

struct Machine {
    id: EndpointId,
    membership: Membership,
    router: Router,
    sync: Option<SyncTask>,
}

impl Net {
    fn new() -> Self {
        let key = SecretKey::generate();
        Self {
            id: NetworkId::new(key.public()),
            key,
            lookup: MemoryLookup::new(),
        }
    }

    fn sign(&self, machine: EndpointId, name: &str) -> Credential {
        let member = Member {
            name: name.into(),
            ..Member::default()
        };
        let body = CertBody::new(
            self.id,
            self.key.public(),
            machine,
            cert::now() - 60,
            3_600,
            Claims::Member(member),
        );
        Credential::Chain(Chain {
            member: Cert::sign(body, &self.key).unwrap(),
            issuer: None,
        })
    }

    async fn machine(&self, name: &str) -> Machine {
        let key = SecretKey::generate();
        let endpoint = bind_with(key.clone()).await;
        self.lookup.add_endpoint_info(loopback_addr(&endpoint));
        endpoint.address_lookup().unwrap().add(self.lookup.clone());
        let membership = Membership::new(endpoint.clone(), Arc::default(), None);
        membership.configure(Some(self.id), Some(self.sign(key.public(), name)), vec![]);
        let router = Router::builder(endpoint)
            .accept(ALPN, membership.clone())
            .accept(SYNC_ALPN, SyncHandler(membership.clone()))
            .spawn();
        Machine {
            id: key.public(),
            membership,
            router,
            sync: None,
        }
    }

    /// Machines that all know each other and have nothing left to tell.
    async fn settled(&self) -> Vec<Machine> {
        let mut machines = Vec::new();
        for n in 0..MACHINES {
            machines.push(self.machine(&format!("m{n}")).await);
        }
        for _ in 0..2 {
            for machine in &machines[1..] {
                let _ = machine.membership.sync_with(machines[0].id).await;
            }
        }
        for machine in &mut machines {
            assert_eq!(machine.membership.identities().len(), MACHINES);
            machine.sync = Some(machine.membership.spawn_sync());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        machines
    }

    fn revoke_something(&self) -> RevocationList {
        let body = RevocationBody {
            network: self.id,
            serial: 1,
            entries: vec![(
                Revoked::Key(SecretKey::generate().public()),
                cert::now() + 3_600,
            )],
        };
        RevocationList::sign(body, &self.key).unwrap()
    }
}

async fn soon_all(machines: &[Machine], knows: impl Fn(&Membership) -> bool) {
    let know = || machines.iter().filter(|m| knows(&m.membership)).count();
    let all = async {
        while know() < machines.len() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let told = tokio::time::timeout(SOON, all).await;
    assert!(
        told.is_ok(),
        "only {} of {} know after {SOON:?}",
        know(),
        machines.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_reaches_everyone_soon() {
    let net = Net::new();
    let machines = net.settled().await;
    let list = net.revoke_something();
    machines[0].membership.update_revocations(list).unwrap();
    soon_all(&machines, |m| m.revocations().is_some()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_gets_past_machines_that_are_off() {
    let net = Net::new();
    let mut machines = net.settled().await;
    for mut off in machines.split_off(MACHINES * 2 / 3) {
        off.sync = None;
        off.router.shutdown().await.unwrap();
    }
    let list = net.revoke_something();
    machines[0].membership.update_revocations(list).unwrap();
    soon_all(&machines, |m| m.revocations().is_some()).await;
}

/// It does what a daemon does after joining: shows itself to its issuer and syncs.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_machine_reaches_everyone_soon() {
    let net = Net::new();
    let machines = net.settled().await;
    let mut new = net.machine("new").await;
    new.membership.learn_peer(machines[0].id).await;
    let _ = new.membership.sync_with(machines[0].id).await;
    new.sync = Some(new.membership.spawn_sync());
    let knows_it = |m: &Membership| m.identities().iter().any(|(id, _)| *id == new.id);
    soon_all(&machines, knows_it).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sync_that_worked_doesnt_report_failure() {
    let net = Net::new();
    let (home, work) = (net.machine("home").await, net.machine("work").await);
    for n in 0..300 {
        let new = SecretKey::generate().public();
        let credential = net.sign(new, &format!("m{n}"));
        work.membership.spread(credential).unwrap();
        let synced = work.membership.sync_with(home.id).await;
        assert!(synced.is_ok(), "sync {n}: {synced:?}");
    }
}
