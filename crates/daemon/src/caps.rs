//! Linux capability sets, through capget(2) and capset(2).
//!
//! The daemon may hold CAP_NET_ADMIN for the tun device and the firewall, from a file
//! capability or from systemd's `AmbientCapabilities`. Ambient capabilities pass to every
//! program a process starts, shells included, so the daemon drops its inheritable and ambient
//! sets at start and hands its network capabilities on only to the firewall tool.

const CAP_NET_ADMIN: u32 = 12;
const CAP_NET_RAW: u32 = 13;
const NETWORK: u32 = 1 << CAP_NET_ADMIN | 1 << CAP_NET_RAW;
/// `_LINUX_CAPABILITY_VERSION_3`: 64-bit sets, as two words each.
const VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct Header {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Data {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const HEADER: Header = Header {
    version: VERSION_3,
    pid: 0,
};

fn get() -> Option<[Data; 2]> {
    let mut data = [Data::default(); 2];
    // SAFETY: HEADER and data are laid out as the kernel expects for version 3.
    let ok = unsafe { libc::syscall(libc::SYS_capget, &HEADER, data.as_mut_ptr()) } == 0;
    ok.then_some(data)
}

fn set(data: &[Data; 2]) -> bool {
    // SAFETY: as in `get`.
    unsafe { libc::syscall(libc::SYS_capset, &HEADER, data.as_ptr()) == 0 }
}

/// Applies a `PR_CAP_AMBIENT_*` operation to this thread's ambient set.
fn ambient(op: libc::c_int, cap: u32) {
    // SAFETY: PR_CAP_AMBIENT only changes this thread's ambient set. prctl is variadic and the
    // kernel reads every argument as an unsigned long, so pass them as such.
    unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            op as libc::c_ulong,
            cap as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
}

/// Keeps this process's capabilities from passing to the programs it starts. It keeps them
/// itself. Capabilities are per thread, so call it before starting any.
pub fn keep_to_self() {
    if let Some(mut data) = get()
        && data.iter().any(|d| d.inheritable != 0)
    {
        for d in &mut data {
            d.inheritable = 0;
        }
        if !set(&data) {
            eprintln!("warning: couldn't drop inheritable capabilities");
        }
    }
    ambient(libc::PR_CAP_AMBIENT_CLEAR_ALL, 0);
}

/// Lets the program about to run have CAP_NET_ADMIN and CAP_NET_RAW, those of them this
/// process has. iptables needs CAP_NET_RAW as well when the firewall's rules match ipsets.
/// For `pre_exec`: it runs in the child between fork and exec and only makes raw syscalls.
/// When something fails the capabilities are left out, and the program then reports the
/// permission error itself.
pub(crate) fn pass_network_caps() -> std::io::Result<()> {
    let Some(mut data) = get() else {
        return Ok(());
    };
    let held = data[0].permitted & NETWORK;
    data[0].inheritable |= held;
    if held != 0 && set(&data) {
        for cap in [CAP_NET_ADMIN, CAP_NET_RAW] {
            if held & (1 << cap) != 0 {
                ambient(libc::PR_CAP_AMBIENT_RAISE, cap);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This thread's inheritable and ambient sets, which the programs it starts get.
    fn own_sets() -> (String, String) {
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap()
                .trim()
                .to_string()
        };
        (field("CapInh:"), field("CapAmb:"))
    }

    #[test]
    fn nothing_is_left_to_inherit() {
        keep_to_self();
        let zero = "0000000000000000".to_string();
        assert_eq!(own_sets(), (zero.clone(), zero));
        assert!(get().is_some_and(|data| data.iter().all(|d| d.inheritable == 0)));
    }
}
