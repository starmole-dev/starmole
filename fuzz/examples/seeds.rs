//! Writes inputs to start from to `corpus/`.

use std::path::Path;

fn main() -> std::io::Result<()> {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let mut seeds = starmole_core::fuzzing::seeds();
    seeds.push(("ssh_cert", starmole_fuzz::ssh_seed()));
    for (n, (target, data)) in seeds.into_iter().enumerate() {
        let dir = corpus.join(target);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join(format!("seed-{n}")), data)?;
    }
    Ok(())
}
