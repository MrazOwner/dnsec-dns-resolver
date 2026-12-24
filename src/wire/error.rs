//! Wire-format error types.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("message truncated")]
    TruncatedMessage,

    #[error("header truncated")]
    TruncatedHeader,

    #[error("name truncated or out of bounds")]
    TruncatedName,

    #[error("invalid label (empty, too long, or bad encoding)")]
    InvalidLabel,

    #[error("name exceeds 255 wire bytes")]
    NameTooLong,

    #[error("unsupported label type bits")]
    InvalidLabelType,

    #[error("compression pointer points outside the message")]
    CompressionPointerOutOfBounds,

    #[error("compression pointer loop or excessive jumps")]
    CompressionLoop,

    #[error("RDATA truncated")]
    TruncatedRData,

    #[error("invalid RDATA for type")]
    InvalidRData,

    #[error("trailing bytes in RDATA")]
    TrailingRData,

    #[error("section count exceeds message bounds")]
    SectionCountOverflow,

    #[error("question section required but missing")]
    MissingQuestion,
}

pub type Result<T> = std::result::Result<T, WireError>;
