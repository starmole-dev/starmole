#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| starmole_fuzz::within(data, 64, starmole_core::fuzzing::ssh_cert));
