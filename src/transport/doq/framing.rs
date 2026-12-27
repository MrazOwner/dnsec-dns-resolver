//! 2-octet big-endian length-prefix framing (RFC 7766 §4.1) applied over
//! quinn streams, exactly as RFC 9250 §4.2 requires for DoQ: the content of
//! each stream is the same byte sequence a TCP connection would carry for a
//! single query/response exchange.

use quinn::{ReadExactError, RecvStream, SendStream, WriteError};

use crate::transport::TransportError;

/// Write one length-prefixed DNS message to a quinn send stream.
pub async fn write_framed(send: &mut SendStream, msg: &[u8]) -> Result<(), TransportError> {
    let len = u16::try_from(msg.len()).map_err(|_| TransportError::MessageTooLarge(msg.len()))?;
    if len == 0 {
        return Err(TransportError::Framing(
            "refusing to frame a zero-length dns message".to_string(),
        ));
    }
    let header = len.to_be_bytes();
    send.write_all(&header).await.map_err(map_write)?;
    send.write_all(msg).await.map_err(map_write)?;
    Ok(())
}

/// Read one length-prefixed DNS message from a quinn receive stream.
pub async fn read_framed(recv: &mut RecvStream) -> Result<Vec<u8>, TransportError> {
    let mut header = [0u8; 2];
    recv.read_exact(&mut header).await.map_err(map_read)?;
    let len = u16::from_be_bytes(header) as usize;
    if len == 0 {
        return Err(TransportError::Framing(
            "peer sent a zero-length dns message".to_string(),
        ));
    }
    let mut msg = vec![0u8; len];
    recv.read_exact(&mut msg).await.map_err(map_read)?;
    Ok(msg)
}

fn map_write(e: WriteError) -> TransportError {
    TransportError::Io(std::io::Error::other(e))
}

fn map_read(e: ReadExactError) -> TransportError {
    TransportError::Io(std::io::Error::other(e))
}
