//! Names machines get when nobody picked one: the host name a machine joins with, and
//! `host.user` for a machine someone signed in on, made unique among the names in use.

/// The longest name made here.
const MAX: usize = 32;

/// `text` as a name: lowercase letters, digits and dashes, with anything else as a dash,
/// at most [`MAX`] long. `None` when nothing is left.
pub fn label(text: &str) -> Option<String> {
    let mut name = String::with_capacity(text.len().min(MAX));
    for c in text.chars().flat_map(char::to_lowercase) {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if c == '-' && (name.is_empty() || name.ends_with('-')) {
            continue;
        }
        if name.len() == MAX {
            break;
        }
        name.push(c);
    }
    let name = name.trim_end_matches('-');
    (!name.is_empty()).then(|| name.to_owned())
}

/// This machine's host name as a name: its first label, so `vega.example.com` and macOS's
/// `vega.local` are both `vega`.
pub fn this_host() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for its length, and gethostname writes at most that much.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0)?;
    let host = std::str::from_utf8(&buf[..end]).ok()?;
    label(host.split('.').next()?)
}

/// The name for a machine `user` signed in on: `host.user`, with the user's part before any
/// `@`. Just the host without a user.
pub fn signed_in(host: &str, user: Option<&str>) -> Option<String> {
    let host = label(host)?;
    Some(match user.and_then(|user| label(user.split('@').next()?)) {
        Some(user) => format!("{host}.{user}"),
        None => host,
    })
}

/// `name`, or the first of `name-2`, `name-3` and so on that `taken` says is free.
pub fn unused(name: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_owned();
    }
    (2..)
        .map(|n| format!("{name}-{n}"))
        .find(|candidate| !taken(candidate))
        .expect("an unused number")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_keeps_letters_digits_and_single_dashes() {
        assert_eq!(
            label("Alice's MacBook Pro").as_deref(),
            Some("alice-s-macbook-pro")
        );
        assert_eq!(label("--vega__01--").as_deref(), Some("vega-01"));
        assert_eq!(label("VEGA").as_deref(), Some("vega"));
        assert_eq!(label("...").as_deref(), None);
        assert_eq!(label("").as_deref(), None);
        assert_eq!(label(&"a".repeat(40)).unwrap().len(), MAX);
        assert_eq!(
            label(&format!("{}-b", "a".repeat(31))).as_deref(),
            Some(&*"a".repeat(31))
        );
    }

    #[test]
    fn a_signed_in_machine_is_its_host_and_its_user() {
        assert_eq!(
            signed_in("vega", Some("alice@example.com")).as_deref(),
            Some("vega.alice")
        );
        assert_eq!(
            signed_in("Vega", Some("Alice")).as_deref(),
            Some("vega.alice")
        );
        assert_eq!(signed_in("vega", None).as_deref(), Some("vega"));
        assert_eq!(signed_in("vega", Some("@")).as_deref(), Some("vega"));
        assert_eq!(signed_in("...", Some("alice")), None);
    }

    #[test]
    fn a_taken_name_gets_the_next_free_number() {
        let taken = ["vega", "vega-2"];
        assert_eq!(unused("vega", |n| taken.contains(&n)), "vega-3");
        assert_eq!(unused("mac", |n| taken.contains(&n)), "mac");
    }

    #[test]
    fn this_host_is_a_name() {
        if let Some(host) = this_host() {
            assert_eq!(label(&host).as_deref(), Some(host.as_str()));
        }
    }
}
