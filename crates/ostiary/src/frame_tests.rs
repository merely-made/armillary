// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

use std::io::Cursor;

use super::*;

#[derive(Debug, serde::Deserialize)]
enum Expected {
    Accepted,
}

struct FailsAfterWriting;
impl Serialize for FailsAfterWriting {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(2))?;
        seq.serialize_element("secret-partial-body")?;
        Err(serde::ser::Error::custom("secret-serializer-error"))
    }
}

fn assert_redacted(error: FrameError) {
    use std::error::Error;
    let display = error.to_string();
    let debug = format!("{error:?}");
    assert!(!display.contains("secret-"), "{display}");
    assert!(!debug.contains("secret-"), "{debug}");
    assert!(error.source().is_none());
}

#[test]
fn typed_json_and_partial_serialization_errors_are_redacted() {
    let body = b"\"secret-variant\"";
    let mut wire = (body.len() as u32).to_ne_bytes().to_vec();
    wire.extend_from_slice(body);
    let observations = observe_wipe();
    assert_redacted(read_native_message::<_, Expected>(&mut Cursor::new(wire)).unwrap_err());
    finish_wipe_observation(&observations, body.len());
    let mut output = Vec::new();
    assert_redacted(write_native_message(&mut output, &FailsAfterWriting).unwrap_err());
    assert!(output.is_empty());
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
#[tokio::test]
async fn async_json_and_partial_serialization_errors_are_redacted() {
    let body = b"\"secret-variant\"";
    let mut wire = (body.len() as u32).to_ne_bytes().to_vec();
    wire.extend_from_slice(body);
    let observations = observe_wipe();
    assert_redacted(
        read_native_message_async::<_, Expected>(&mut Cursor::new(wire))
            .await
            .unwrap_err(),
    );
    finish_wipe_observation(&observations, body.len());
    let mut output = Vec::new();
    assert_redacted(
        write_native_message_async(&mut output, &FailsAfterWriting)
            .await
            .unwrap_err(),
    );
    assert!(output.is_empty());
}

fn observe_wipe() -> std::rc::Rc<std::cell::RefCell<Vec<(usize, bool, bool)>>> {
    let observations = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let result = observations.clone();
    WIPE_OBSERVER.with(|observer| {
        *observer.borrow_mut() = Some(Box::new(move |len, had_data, bytes| {
            result
                .borrow_mut()
                .push((len, had_data, bytes.iter().all(|byte| *byte == 0)));
        }));
    });
    observations
}

fn finish_wipe_observation(
    observations: &std::rc::Rc<std::cell::RefCell<Vec<(usize, bool, bool)>>>,
    min_len: usize,
) {
    WIPE_OBSERVER.with(|observer| *observer.borrow_mut() = None);
    let observations = observations.borrow();
    assert!(
        observations
            .iter()
            .any(|(len, had_data, wiped)| *len >= min_len && *had_data && *wiped),
        "{observations:?}"
    );
}

#[test]
fn partial_read_and_serialization_failure_wipe_owned_buffers() {
    let observations = observe_wipe();
    let mut wire = 24u32.to_ne_bytes().to_vec();
    wire.extend_from_slice(b"secret-partial");
    struct PartialReader(Cursor<Vec<u8>>);
    impl Read for PartialReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            Read::read(&mut self.0, buf)
        }
    }
    assert!(
        read_native_message::<_, serde_json::Value>(&mut PartialReader(Cursor::new(wire))).is_err()
    );
    finish_wipe_observation(&observations, 24);

    let observations = observe_wipe();
    assert!(write_native_message(&mut Vec::new(), &FailsAfterWriting).is_err());
    finish_wipe_observation(&observations, "secret-partial-body".len());
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
#[tokio::test]
async fn cancelling_pending_read_and_write_wipes_owned_buffers() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};
    let observations = observe_wipe();
    let (mut writer, mut reader) = tokio::io::duplex(64);
    writer.write_all(&24u32.to_ne_bytes()).await.unwrap();
    writer.write_all(b"secret-partial").await.unwrap();
    let mut future = Box::pin(read_native_message_async::<_, serde_json::Value>(
        &mut reader,
    ));
    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(future.as_mut().poll(&mut context), Poll::Pending));
    drop(future);
    finish_wipe_observation(&observations, 24);

    let observations = observe_wipe();
    let (mut writer, mut reader) = tokio::io::duplex(64);
    writer.write_all(&24u32.to_ne_bytes()).await.unwrap();
    writer.write_all(b"secret-partial").await.unwrap();
    drop(writer);
    assert!(
        read_native_message_async::<_, serde_json::Value>(&mut reader)
            .await
            .is_err()
    );
    finish_wipe_observation(&observations, 24);

    let observations = observe_wipe();
    let (mut writer, _reader) = tokio::io::duplex(4);
    let message = "secret-write-body";
    let mut future = Box::pin(write_native_message_async(&mut writer, &message));
    assert!(matches!(future.as_mut().poll(&mut context), Poll::Pending));
    drop(future);
    finish_wipe_observation(&observations, message.len());
}

struct FailAfterPrefix(Vec<u8>);

impl Write for FailAfterPrefix {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.0.len() == 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "writer failed",
            ));
        }
        let count = bytes.len().min(4 - self.0.len());
        self.0.extend_from_slice(&bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn writer_failure_after_prefix_wipes_owned_buffer() {
    let observations = observe_wipe();
    let message = "secret-write-body";
    let mut writer = FailAfterPrefix(Vec::new());
    let error = write_native_message(&mut writer, &message).unwrap_err();
    assert!(
        matches!(error, FrameError::Io(ref error) if error.kind() == std::io::ErrorKind::BrokenPipe)
    );
    assert_eq!(writer.0, ((message.len() + 2) as u32).to_ne_bytes());
    finish_wipe_observation(&observations, message.len());
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
impl tokio::io::AsyncWrite for FailAfterPrefix {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Write::write(&mut *self, bytes))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
#[tokio::test]
async fn async_writer_failure_after_prefix_wipes_owned_buffer() {
    let observations = observe_wipe();
    let message = "secret-write-body";
    let mut writer = FailAfterPrefix(Vec::new());
    let error = write_native_message_async(&mut writer, &message)
        .await
        .unwrap_err();
    assert!(
        matches!(error, FrameError::Io(ref error) if error.kind() == std::io::ErrorKind::BrokenPipe)
    );
    assert_eq!(writer.0, ((message.len() + 2) as u32).to_ne_bytes());
    finish_wipe_observation(&observations, message.len());
}

#[test]
fn frames_json_with_a_native_endian_length() {
    let message = serde_json::json!({ "type": "take_notice" });
    let mut bytes = Vec::new();
    write_native_message(&mut bytes, &message).unwrap();
    let body = serde_json::to_vec(&message).unwrap();
    assert_eq!(&bytes[..4], &(body.len() as u32).to_ne_bytes());
    let decoded: serde_json::Value = read_native_message(&mut Cursor::new(bytes))
        .unwrap()
        .unwrap();
    assert_eq!(decoded, message);
}

#[test]
fn end_of_stream_between_frames_is_none_and_mid_prefix_is_an_error() {
    let empty: Option<serde_json::Value> =
        read_native_message(&mut Cursor::new(Vec::new())).unwrap();
    assert!(empty.is_none());
    assert!(matches!(
        read_native_message::<_, serde_json::Value>(&mut Cursor::new(vec![1, 0])),
        Err(FrameError::Io(_))
    ));
}

#[test]
fn an_oversized_length_is_refused_before_its_body_is_read() {
    let bytes = (MAX_NATIVE_MESSAGE_BYTES + 1).to_ne_bytes().to_vec();
    assert!(matches!(
        read_native_message::<_, serde_json::Value>(&mut Cursor::new(bytes)),
        Err(FrameError::TooLarge { .. })
    ));
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
#[tokio::test]
async fn asynchronous_frames_match_the_synchronous_wire() {
    let message = serde_json::json!({ "type": "failure", "message": "no" });
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    write_native_message_async(&mut writer, &message)
        .await
        .unwrap();
    drop(writer);
    let decoded: serde_json::Value = read_native_message_async(&mut reader)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decoded, message);
    let mut sync = Vec::new();
    write_native_message(&mut sync, &message).unwrap();
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    write_native_message_async(&mut writer, &message)
        .await
        .unwrap();
    drop(writer);
    let mut wire = Vec::new();
    reader.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire, sync);
}

#[test]
fn frames_canonical_cbor_with_a_native_endian_length() {
    let message = serde_json::json!({ "type": "take_notice", "id": 7 });
    let mut bytes = Vec::new();
    write_cbor_message(&mut bytes, &message).unwrap();
    let body = cbor_core::Value::serialized(&message).unwrap().encode();
    assert_eq!(&bytes[..4], &(body.len() as u32).to_ne_bytes());
    assert_eq!(&bytes[4..], body.as_slice());
    let decoded: serde_json::Value = read_cbor_message(&mut Cursor::new(bytes)).unwrap().unwrap();
    assert_eq!(decoded, message);
}

fn cbor_frame(body: &[u8]) -> Vec<u8> {
    let mut wire = (body.len() as u32).to_ne_bytes().to_vec();
    wire.extend_from_slice(body);
    wire
}

#[test]
fn a_non_canonical_cbor_body_is_refused_and_its_canonical_twin_read() {
    // 1 in two bytes, and a map whose keys are out of order.
    let cases: [(&[u8], &[u8]); 2] = [
        (&[0x18, 0x01], &[0x01]),
        (
            &[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02],
            &[0xa2, 0x61, b'a', 0x02, 0x61, b'b', 0x01],
        ),
    ];
    for (loose, canonical) in cases {
        let refused =
            read_cbor_message::<_, serde_json::Value>(&mut Cursor::new(cbor_frame(loose)));
        assert!(
            matches!(refused, Err(FrameError::Cbor(CborDiagnostic::NonCanonical))),
            "{refused:?}"
        );
        // Positive control: the same value, canonically encoded, is read.
        let read: serde_json::Value = read_cbor_message(&mut Cursor::new(cbor_frame(canonical)))
            .unwrap()
            .unwrap();
        assert_eq!(
            cbor_core::Value::serialized(&read).unwrap().encode(),
            canonical
        );
    }
}

#[test]
fn a_cbor_body_with_trailing_bytes_or_a_json_body_is_refused() {
    for body in [&[0x01, 0x01][..], br#"{"type":"take_notice"}"#] {
        assert!(matches!(
            read_cbor_message::<_, serde_json::Value>(&mut Cursor::new(cbor_frame(body))),
            Err(FrameError::Cbor(CborDiagnostic::Malformed(_)))
        ));
    }
}

#[test]
fn cbor_type_errors_are_redacted_and_wipe_the_body() {
    let body = cbor_core::Value::serialized("secret-variant")
        .unwrap()
        .encode();
    let observations = observe_wipe();
    let error = read_cbor_message::<_, Expected>(&mut Cursor::new(cbor_frame(&body))).unwrap_err();
    assert!(matches!(
        error,
        FrameError::Cbor(CborDiagnostic::Unexpected)
    ));
    assert_redacted(error);
    finish_wipe_observation(&observations, body.len());
    let mut output = Vec::new();
    let error = write_cbor_message(&mut output, &FailsAfterWriting).unwrap_err();
    assert!(matches!(
        error,
        FrameError::Cbor(CborDiagnostic::Unserializable)
    ));
    assert_redacted(error);
    assert!(output.is_empty());
}

#[cfg(all(feature = "native", any(unix, windows), not(target_arch = "wasm32")))]
#[tokio::test]
async fn asynchronous_cbor_frames_match_the_synchronous_wire() {
    let message = serde_json::json!({ "type": "failure", "message": "no" });
    let mut sync = Vec::new();
    write_cbor_message(&mut sync, &message).unwrap();
    let (mut writer, mut reader) = tokio::io::duplex(1024);
    write_cbor_message_async(&mut writer, &message)
        .await
        .unwrap();
    drop(writer);
    let mut wire = Vec::new();
    reader.read_to_end(&mut wire).await.unwrap();
    assert_eq!(wire, sync);
    let decoded: serde_json::Value = read_cbor_message_async(&mut Cursor::new(wire))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(decoded, message);
    let mut loose = Cursor::new(cbor_frame(&[0x18, 0x01]));
    let refused = read_cbor_message_async::<_, serde_json::Value>(&mut loose).await;
    assert!(matches!(
        refused,
        Err(FrameError::Cbor(CborDiagnostic::NonCanonical))
    ));
}

/// Serializes as one CBOR byte string.
struct Bytes(Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

fn too_large(result: Result<impl std::fmt::Debug, FrameError>, bound: u32) -> bool {
    matches!(result, Err(FrameError::TooLarge { max, .. }) if max == bound)
}

#[test]
fn the_browser_door_takes_one_mebibyte_and_not_a_byte_more() {
    let max = MAX_NATIVE_MESSAGE_BYTES as usize;
    // A JSON string of n letters is n + 2 bytes.
    let at = "a".repeat(max - 2);
    let mut wire = Vec::new();
    write_native_message(&mut wire, &at).unwrap();
    assert_eq!(wire.len(), 4 + max);
    let read: String = read_native_message(&mut Cursor::new(wire))
        .unwrap()
        .unwrap();
    assert_eq!(read.len(), max - 2);
    let mut refused = Vec::new();
    assert!(too_large(
        write_native_message(&mut refused, &"a".repeat(max - 1)),
        MAX_NATIVE_MESSAGE_BYTES
    ));
    assert!(refused.is_empty());
    // The application bound does not leak onto this door.
    let prefix = (MAX_NATIVE_MESSAGE_BYTES + 1).to_ne_bytes().to_vec();
    assert!(too_large(
        read_native_message::<_, String>(&mut Cursor::new(prefix)),
        MAX_NATIVE_MESSAGE_BYTES
    ));
}

#[test]
fn the_application_door_takes_256_mebibytes_and_not_a_byte_more() {
    let max = MAX_APP_MESSAGE_BYTES as usize;
    // A byte string this long has a five-byte head.
    let mut wire = Vec::new();
    write_cbor_message(&mut wire, &Bytes(vec![7; max - 5])).unwrap();
    assert_eq!(wire.len(), 4 + max);
    let read: serde::de::IgnoredAny = read_cbor_message(&mut Cursor::new(&wire)).unwrap().unwrap();
    let _ = read;
    drop(wire);
    assert!(too_large(
        write_cbor_message(&mut std::io::sink(), &Bytes(vec![7; max - 4])),
        MAX_APP_MESSAGE_BYTES
    ));
    // Refused from the prefix alone, before any body is read.
    let prefix = (MAX_APP_MESSAGE_BYTES + 1).to_ne_bytes().to_vec();
    assert!(too_large(
        read_cbor_message::<_, serde::de::IgnoredAny>(&mut Cursor::new(prefix)),
        MAX_APP_MESSAGE_BYTES
    ));
    // Over the browser bound is well inside this one.
    let over_browser = Bytes(vec![1; MAX_NATIVE_MESSAGE_BYTES as usize]);
    let mut wire = Vec::new();
    write_cbor_message(&mut wire, &over_browser).unwrap();
    assert!(read_cbor_message::<_, serde::de::IgnoredAny>(&mut Cursor::new(wire)).is_ok());
}
