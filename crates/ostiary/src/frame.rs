use std::io::{Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;
#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_NATIVE_MESSAGE_BYTES: u32 = 1024 * 1024;

pub const MAX_APP_MESSAGE_BYTES: u32 = 256 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("native messaging frame of {len} bytes exceeds the {max} byte bound")]
    TooLarge { len: u64, max: u32 },
    #[error("native messaging stream failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("native messaging JSON failed: {0}")]
    Json(JsonDiagnostic),
    #[error("native messaging CBOR failed: {0}")]
    Cbor(CborDiagnostic),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CborDiagnostic {
    #[error("not canonical CBOR::Core")]
    NonCanonical,
    #[error("not one well-formed CBOR item: {0}")]
    Malformed(cbor_core::Error),
    #[error("a CBOR item that is not the message expected")]
    Unexpected,
    #[error("the message does not serialize as CBOR")]
    Unserializable,
}

impl From<cbor_core::Error> for CborDiagnostic {
    fn from(error: cbor_core::Error) -> Self {
        match error {
            cbor_core::Error::NonDeterministic => Self::NonCanonical,
            other => Self::Malformed(other),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{category:?} at line {line} column {column}")]
pub struct JsonDiagnostic {
    pub category: serde_json::error::Category,
    pub line: usize,
    pub column: usize,
}

impl From<serde_json::Error> for FrameError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(JsonDiagnostic {
            category: error.classify(),
            line: error.line(),
            column: error.column(),
        })
    }
}

struct Body(Zeroizing<Vec<u8>>);

impl Drop for Body {
    fn drop(&mut self) {
        #[cfg(test)]
        let before = (self.0.len(), self.0.iter().any(|byte| *byte != 0));
        self.0.as_mut_slice().zeroize();
        #[cfg(test)]
        WIPE_OBSERVER.with(|observer| {
            if let Some(observer) = observer.borrow().as_ref() {
                observer(before.0, before.1, &self.0);
            }
        });
    }
}

#[cfg(test)]
thread_local! {
    static WIPE_OBSERVER: std::cell::RefCell<Option<Box<dyn Fn(usize, bool, &[u8])>>> = std::cell::RefCell::new(None);
}

#[derive(Clone, Copy)]
enum Codec {
    Json,
    Cbor,
}

impl Codec {
    fn max(self) -> u32 {
        match self {
            Self::Json => MAX_NATIVE_MESSAGE_BYTES,
            Self::Cbor => MAX_APP_MESSAGE_BYTES,
        }
    }

    fn encode<T: Serialize>(self, message: &T, body: &mut Vec<u8>) -> Result<(), FrameError> {
        match self {
            Self::Json => serde_json::to_writer(body, message)?,
            Self::Cbor => cbor_core::Value::serialized(message)
                .map_err(|_| FrameError::Cbor(CborDiagnostic::Unserializable))?
                .write_to(body)?,
        }
        Ok(())
    }

    fn decode<T: DeserializeOwned>(self, body: &[u8]) -> Result<T, FrameError> {
        match self {
            Self::Json => Ok(serde_json::from_slice(body)?),
            Self::Cbor => cbor_core::DecodeOptions::new()
                .length_limit(u64::from(MAX_APP_MESSAGE_BYTES))
                .oom_mitigation(body.len())
                .decode(body)
                .map_err(|error| FrameError::Cbor(error.into()))?
                .deserialized()
                .map_err(|_| FrameError::Cbor(CborDiagnostic::Unexpected)),
        }
    }
}

pub fn read_native_message<R, T>(reader: &mut R) -> Result<Option<T>, FrameError>
where
    R: Read,
    T: DeserializeOwned,
{
    read_frame(reader, Codec::Json)
}

pub fn write_native_message<W, T>(writer: &mut W, message: &T) -> Result<(), FrameError>
where
    W: Write,
    T: Serialize,
{
    write_frame(writer, message, Codec::Json)
}

pub fn read_cbor_message<R, T>(reader: &mut R) -> Result<Option<T>, FrameError>
where
    R: Read,
    T: DeserializeOwned,
{
    read_frame(reader, Codec::Cbor)
}

pub fn write_cbor_message<W, T>(writer: &mut W, message: &T) -> Result<(), FrameError>
where
    W: Write,
    T: Serialize,
{
    write_frame(writer, message, Codec::Cbor)
}

fn read_frame<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    codec: Codec,
) -> Result<Option<T>, FrameError> {
    let mut length = [0u8; 4];
    let mut read = 0usize;
    while read < length.len() {
        match reader.read(&mut length[read..])? {
            0 if read == 0 => return Ok(None),
            0 => return Err(truncated_prefix()),
            count => read += count,
        }
    }
    let length = bounded(u32::from_ne_bytes(length), codec.max())?;
    let mut body = Body(Zeroizing::new(vec![0u8; length as usize]));
    reader.read_exact(&mut body.0)?;
    codec.decode(&body.0).map(Some)
}

fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
    codec: Codec,
) -> Result<(), FrameError> {
    let mut body = Body(Zeroizing::new(Vec::new()));
    codec.encode(message, &mut body.0)?;
    let length = body_length(&body.0, codec.max())?;
    writer.write_all(&length.to_ne_bytes())?;
    writer.write_all(&body.0)?;
    writer.flush()?;
    Ok(())
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
pub async fn read_native_message_async<R, T>(reader: &mut R) -> Result<Option<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_async(reader, Codec::Json).await
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
pub async fn write_native_message_async<W, T>(writer: &mut W, message: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_async(writer, message, Codec::Json).await
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
pub async fn read_cbor_message_async<R, T>(reader: &mut R) -> Result<Option<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    read_frame_async(reader, Codec::Cbor).await
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
pub async fn write_cbor_message_async<W, T>(writer: &mut W, message: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_async(writer, message, Codec::Cbor).await
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
async fn read_frame_async<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    codec: Codec,
) -> Result<Option<T>, FrameError> {
    let mut length = [0u8; 4];
    let mut read = 0usize;
    while read < length.len() {
        match AsyncReadExt::read(reader, &mut length[read..]).await? {
            0 if read == 0 => return Ok(None),
            0 => return Err(truncated_prefix()),
            count => read += count,
        }
    }
    let length = bounded(u32::from_ne_bytes(length), codec.max())?;
    let mut body = Body(Zeroizing::new(vec![0u8; length as usize]));
    AsyncReadExt::read_exact(reader, &mut body.0).await?;
    codec.decode(&body.0).map(Some)
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
async fn write_frame_async<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    message: &T,
    codec: Codec,
) -> Result<(), FrameError> {
    let mut body = Body(Zeroizing::new(Vec::new()));
    codec.encode(message, &mut body.0)?;
    let length = body_length(&body.0, codec.max())?;
    AsyncWriteExt::write_all(writer, &length.to_ne_bytes()).await?;
    AsyncWriteExt::write_all(writer, &body.0).await?;
    AsyncWriteExt::flush(writer).await?;
    Ok(())
}

fn truncated_prefix() -> FrameError {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "native messaging length prefix was truncated",
    )
    .into()
}

fn bounded(length: u32, max: u32) -> Result<u32, FrameError> {
    if length > max {
        return Err(FrameError::TooLarge {
            len: u64::from(length),
            max,
        });
    }
    Ok(length)
}

fn body_length(body: &[u8], max: u32) -> Result<u32, FrameError> {
    let length = u32::try_from(body.len()).map_err(|_| FrameError::TooLarge {
        len: body.len() as u64,
        max,
    })?;
    bounded(length, max)
}

#[cfg(test)]
#[path = "frame_tests.rs"]
mod tests;
