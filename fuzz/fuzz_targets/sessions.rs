//! What clients and servers of shells, commands and forwards send each other.
#![no_main]

use libfuzzer_sys::fuzz_target;
use starmole_core::fuzzing::message;
use starmole_proto_fwd::{ForwardReply, ForwardRequest};
use starmole_proto_shell::exec::{ExecClientFrame, ExecRequest, ExecServerFrame};
use starmole_proto_shell::{ClientFrame, ServerFrame, ShellReply, ShellRequest};

fuzz_target!(|data: &[u8]| starmole_fuzz::within(data, 64, |data| {
    let Some((kind, bytes)) = data.split_first() else {
        return;
    };
    match kind % 9 {
        0 => drop(message::<ShellRequest>(bytes)),
        1 => drop(message::<ShellReply>(bytes)),
        2 => drop(message::<ClientFrame>(bytes)),
        3 => drop(message::<ServerFrame>(bytes)),
        4 => drop(message::<ExecRequest>(bytes)),
        5 => drop(message::<ExecClientFrame>(bytes)),
        6 => drop(message::<ExecServerFrame>(bytes)),
        7 => drop(message::<ForwardRequest>(bytes)),
        _ => drop(message::<ForwardReply>(bytes)),
    }
}));
