//! `starmole/exchange/1`: signing in at an auth service. A machine shows a proof of some
//! kind, the auth service runs a verifier for that kind, and the two talk until the
//! verifier says what the machine is worth or refuses. The machine then gets a certificate
//! from the auth service, within the limits the network key gave it.
//!
//! Any key may connect: the proof is what counts. The certificate is always for the key
//! that connected.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::cert::Chain;
use crate::framing::{read_frame, write_frame};
use crate::network::NetworkId;

pub const ALPN: &[u8] = b"starmole/exchange/1";

/// Opens a sign-in.
#[derive(Debug, Serialize, Deserialize)]
pub struct Hello {
    pub network: NetworkId,
    /// The kind of proof, like `ssh`.
    pub kind: String,
    /// The proof itself, if the machine brings one. Some kinds ask for everything they
    /// need during the conversation instead.
    pub proof: String,
}

/// What the auth service says next.
#[derive(Debug, Serialize, Deserialize)]
pub enum Step {
    /// Something to show the person signing in.
    Show(String),
    /// A question for them; the machine replies with an [`Answer`].
    Ask {
        text: String,
        secret: bool,
    },
    Done(Box<Chain>),
    Refused(String),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Answer(pub String);

/// Signs in on `stream`, showing what the auth service says with `show` and getting answers
/// to its questions from `ask`. Returns the certificate it hands out.
pub async fn sign_in<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    hello: &Hello,
    mut show: impl FnMut(&str),
    mut ask: impl FnMut(&str, bool) -> Result<String>,
) -> Result<Chain> {
    write_frame(stream, hello).await?;
    loop {
        match read_frame(stream).await? {
            Some(Step::Show(text)) => show(&text),
            Some(Step::Ask { text, secret }) => {
                write_frame(stream, &Answer(ask(&text, secret)?)).await?;
            }
            Some(Step::Done(chain)) => return Ok(*chain),
            Some(Step::Refused(why)) => bail!("sign-in refused: {why}"),
            None => bail!("the auth service closed the stream before answering"),
        }
    }
}
