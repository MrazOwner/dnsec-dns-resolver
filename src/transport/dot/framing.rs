//! 2-byte big-endian length-prefix framing (RFC 7766 §4.1) applied over a
//! TLS stream. The same helpers are reused by the plain TCP transport and by
//! the DoH layer when it needs length-prefixed bodies.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::transport::TransportError;

/// Write one length-prefixed DNS message: 2-byte length, then the payload.
pub async fn write_framed<W>(w: &mut W, msg: &[u8]) -> Result<(), TransportError>
where
    W: AsyncWrite + Unpin,
{
    let len = u16::try_from(msg.len()).map_err(|_| TransportError::MessageTooLarge(msg.len()))?;
    if len == 0 {
        return Err(TransportError::Framing(
            "refusing to frame a zero-length dns message".to_string(),
        ));
    }
    let mut header = [0u8; 2];
    header.copy_from_slice(&len.to_be_bytes());
    w.write_all(&header).await?;
    w.write_all(msg).await?;
    // TLS streams buffer writes; flush so the record is pushed immediately.
    w.flush().await?;
    Ok(())
}

/// Read one length-prefixed DNS message from the stream.
pub async fn read_framed<R>(r: &mut R) -> Result<Vec<u8>, TransportError>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 2];
    r.read_exact(&mut header).await?;
    let len = u16::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(TransportError::Framing(
            "peer sent a zero-length dns message".to_string(),
        ));
    }
    let mut msg = vec![0u8; len];
    r.read_exact(&mut msg).await?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn write_then_read_roundtrip() {
        let (mut a, mut b) = duplex(4096);
        let msg = b"hello dns".to_vec();
        write_framed(&mut a, &msg).await.unwrap();
        let got = read_framed(&mut b).await.unwrap();
        assert_eq!(got, msg);
    }

    #[tokio::test]
    async fn rejects_oversized_message() {
        let (mut a, _b) = duplex(4);
        let big = vec![0u8; 65536];
        assert!(matches!(
            write_framed(&mut a, &big).await,
            Err(TransportError::MessageTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn rejects_zero_length_frame() {
        let (mut a, _b) = duplex(4);
        assert!(matches!(
            write_framed(&mut a, &[]).await,
            Err(TransportError::Framing(_))
        ));
    }

    #[tokio::test]
    async fn read_rejects_zero_length_frame() {
        let (mut a, mut b) = duplex(4);
        a.write_all(&[0x00, 0x00]).await.unwrap();
        assert!(matches!(
            read_framed(&mut b).await,
            Err(TransportError::Framing(_))
        ));
    }
}
