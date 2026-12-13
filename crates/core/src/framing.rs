//! Length-prefixed postcard messages over any byte stream: a big-endian `u32` length
//! followed by that many bytes of postcard.

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest frame accepted or sent.
pub const MAX_FRAME: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("frame of {0} bytes exceeds the {1} byte limit")]
    TooLarge(usize, usize),
    #[error("stream ended in the middle of a frame")]
    UnexpectedEof,
    #[error("malformed frame: {0}")]
    Codec(#[from] postcard::Error),
}

pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = postcard::to_stdvec(msg)?;
    if bytes.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(bytes.len(), MAX_FRAME));
    }
    let mut buf = Vec::with_capacity(4 + bytes.len());
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(&bytes);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. Returns `None` if the stream ends cleanly before a new frame starts.
pub async fn read_frame<R, T>(r: &mut R) -> Result<Option<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_within(r, MAX_FRAME).await
}

/// Like [`read_frame`], but refuses a frame of more than `max` bytes, for peers that may be
/// anyone.
pub async fn read_frame_within<R, T>(r: &mut R, max: usize) -> Result<Option<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    match read_bytes(r, max).await? {
        Some(buf) => Ok(Some(postcard::from_bytes(&buf)?)),
        None => Ok(None),
    }
}

/// Like [`read_frame_within`], for a message that gained fields at its end: one from a build
/// before them is read as `Older` and turned into `T`. Builds before the fields read the
/// newer message as before, since a message's trailing bytes are ignored.
pub async fn read_frame_or<R, T, Older>(r: &mut R, max: usize) -> Result<Option<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
    Older: DeserializeOwned + Into<T>,
{
    let Some(buf) = read_bytes(r, max).await? else {
        return Ok(None);
    };
    match postcard::from_bytes(&buf) {
        Ok(message) => Ok(Some(message)),
        Err(e) => postcard::from_bytes::<Older>(&buf)
            .map(|older| Some(older.into()))
            .map_err(|_| e.into()),
    }
}

async fn read_bytes<R>(r: &mut R, max: usize) -> Result<Option<Vec<u8>>, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut len = [0u8; 4];
    let n = read_full(r, &mut len).await?;
    if n == 0 {
        return Ok(None);
    }
    if n < len.len() {
        return Err(FrameError::UnexpectedEof);
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(FrameError::TooLarge(len, max));
    }
    let mut buf = vec![0u8; len];
    if read_full(r, &mut buf).await? < len {
        return Err(FrameError::UnexpectedEof);
    }
    Ok(Some(buf))
}

/// Like `read_exact`, but returns how many bytes were read before EOF.
async fn read_full<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]).await? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    enum Msg {
        Data(Vec<u8>),
        Resize { cols: u16, rows: u16 },
    }

    #[tokio::test]
    async fn roundtrip_several_frames() {
        let (mut a, mut b) = duplex(64);
        let sent = vec![
            Msg::Data(b"hello".to_vec()),
            Msg::Resize { cols: 80, rows: 24 },
            Msg::Data(vec![0; 1000]),
        ];
        let writer = {
            let sent = sent.clone();
            tokio::spawn(async move {
                for m in &sent {
                    write_frame(&mut a, m).await.unwrap();
                }
            })
        };
        for expected in &sent {
            let got: Msg = read_frame(&mut b).await.unwrap().unwrap();
            assert_eq!(&got, expected);
        }
        writer.await.unwrap();
        assert!(read_frame::<_, Msg>(&mut b).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn clean_eof_is_none() {
        let (a, mut b) = duplex(64);
        drop(a);
        assert!(read_frame::<_, Msg>(&mut b).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn eof_inside_length_prefix() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&[0, 0]).await.unwrap();
        drop(a);
        let err = read_frame::<_, Msg>(&mut b).await.unwrap_err();
        assert!(matches!(err, FrameError::UnexpectedEof), "{err}");
    }

    #[tokio::test]
    async fn eof_inside_body() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        a.write_all(&[1, 2, 3]).await.unwrap();
        drop(a);
        let err = read_frame::<_, Msg>(&mut b).await.unwrap_err();
        assert!(matches!(err, FrameError::UnexpectedEof), "{err}");
    }

    #[tokio::test]
    async fn oversize_length_is_rejected_without_reading_body() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&((MAX_FRAME as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let err = read_frame::<_, Msg>(&mut b).await.unwrap_err();
        assert!(matches!(err, FrameError::TooLarge(..)), "{err}");
    }

    #[tokio::test]
    async fn oversize_message_is_not_sent() {
        let (mut a, _b) = duplex(64);
        let err = write_frame(&mut a, &Msg::Data(vec![0; MAX_FRAME + 1]))
            .await
            .unwrap_err();
        assert!(matches!(err, FrameError::TooLarge(..)), "{err}");
    }

    #[tokio::test]
    async fn garbage_body_is_codec_error() {
        let (mut a, mut b) = duplex(64);
        a.write_all(&1u32.to_be_bytes()).await.unwrap();
        a.write_all(&[0xff]).await.unwrap();
        let err = read_frame::<_, Msg>(&mut b).await.unwrap_err();
        assert!(matches!(err, FrameError::Codec(_)), "{err}");
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Before {
        a: u8,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct After {
        a: u8,
        b: Option<String>,
    }

    impl From<Before> for After {
        fn from(before: Before) -> Self {
            Self {
                a: before.a,
                b: None,
            }
        }
    }

    #[tokio::test]
    async fn a_message_from_before_its_new_fields_reads_as_the_older_one() {
        let (mut a, mut b) = duplex(64);
        write_frame(&mut a, &Before { a: 1 }).await.unwrap();
        let after = After {
            a: 2,
            b: Some("x".into()),
        };
        write_frame(&mut a, &after).await.unwrap();
        write_frame(&mut a, &()).await.unwrap();
        drop(a);
        assert_eq!(
            read_frame_or::<_, After, Before>(&mut b, MAX_FRAME)
                .await
                .unwrap(),
            Some(After { a: 1, b: None })
        );
        assert_eq!(
            read_frame_or::<_, After, Before>(&mut b, MAX_FRAME)
                .await
                .unwrap(),
            Some(after)
        );
        assert!(
            read_frame_or::<_, After, Before>(&mut b, MAX_FRAME)
                .await
                .is_err()
        );
        assert_eq!(
            read_frame_or::<_, After, Before>(&mut b, MAX_FRAME)
                .await
                .unwrap(),
            None
        );
    }
}
