// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Typed envelopes shared by applications and the Djinn door broker.
//!
//! Each [`AppMessage`] or [`AppHostMessage`] occupies one application-door
//! frame, a canonical CBOR item (engine split D225). Payload slots are
//! generic so custody and projection can use the same envelope without
//! depending on each other. The common handshake is carried by
//! `super::app_client` on native platforms; clients supply typed operations.

use serde::{Deserialize, Serialize};

use crate::app_admission::{AppAdmissionError, AppId};

/// Schema of the connect answer an application sends.
pub const APP_CONNECT_SCHEMA: &str = "mere.graphshell/app-connect/v1";

/// Schema of the host challenge. Named for the browser door, which defined
/// it first; the application door sends the same challenge.
pub const BROWSER_CHALLENGE_SCHEMA: &str = "mere.graphshell/browser-challenge/v1";

/// First host message on every native-messaging conversation, on either door.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserChallenge {
    pub schema: String,
    pub host_nonce: String,
}

impl BrowserChallenge {
    /// A challenge with a fresh 32-byte host nonce, base64url without padding.
    #[cfg(all(
        feature = "native",
        any(unix, windows),
        not(target_arch = "wasm32")
    ))]
    pub fn fresh() -> Result<Self, NonceError> {
        let mut nonce = [0u8; 32];
        fill_nonce(&mut nonce)?;
        Ok(Self {
            schema: BROWSER_CHALLENGE_SCHEMA.to_string(),
            host_nonce: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                nonce,
            ),
        })
    }
}

/// The operating system could not supply nonce bytes.
#[cfg(all(
    feature = "native",
    any(unix, windows),
    not(target_arch = "wasm32")
))]
#[derive(Debug, thiserror::Error)]
#[error("the operating system could not supply nonce bytes: {0}")]
pub struct NonceError(pub getrandom::Error);

/// Fill `nonce` from the operating system's random source.
#[cfg(all(
    feature = "native",
    any(unix, windows),
    not(target_arch = "wasm32")
))]
pub fn fill_nonce(nonce: &mut [u8]) -> Result<(), NonceError> {
    getrandom::fill(nonce).map_err(NonceError)
}

/// Application-to-host messages.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppMessage<Request, Call> {
    /// Answer the host challenge and open the session.
    Connect {
        schema: String,
        host_nonce: String,
        client_nonce: String,
    },
    /// One carrier request against the admitted endpoint.
    Request { request: Request },
    /// Poll for one available notice with bounded stream intake.
    TakeNotice,
    /// Wait until the admitted endpoint rings with a revision notice.
    WaitNotice,
    /// One typed call on the selected route (custody or a projection provider).
    Call { id: u64, call: Call },
}

/// Host-to-application messages.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppHostMessage<Response, Notice, Answer> {
    Challenge {
        challenge: BrowserChallenge,
    },
    Connected {
        app: AppId,
        session: String,
    },
    Response {
        response: Response,
    },
    Notice {
        notice: Option<Notice>,
    },
    /// The answer to one typed route call, by its id.
    Answer {
        id: u64,
        answer: Answer,
    },
    Failure {
        message: String,
    },
    /// The hello was refused, and why; the stream ends after it (D24).
    Refused {
        refusal: AppAdmissionError,
    },
}

// Read field by field, not as serde's buffered internally tagged enum, so a
// payload still sees a binary format (D219's envelopes need it).
#[path = "wire_serde.rs"]
mod read;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_envelope_keeps_the_existing_wire_shape() {
        let message: AppMessage<String, u32> = AppMessage::Call { id: 7, call: 42 };
        assert_eq!(
            serde_json::to_string(&message).unwrap(),
            r#"{"type":"call","id":7,"call":42}"#
        );
        let answer: AppHostMessage<String, u32, bool> =
            serde_json::from_str(r#"{"type":"answer","id":7,"answer":true}"#).unwrap();
        assert!(matches!(
            answer,
            AppHostMessage::Answer {
                id: 7,
                answer: true
            }
        ));
    }

    #[cfg(all(
        feature = "native",
        any(unix, windows),
        not(target_arch = "wasm32")
    ))]
    #[test]
    fn a_fresh_challenge_carries_a_32_byte_nonce_under_the_shared_schema() {
        let challenge = BrowserChallenge::fresh().expect("nonce");
        assert_eq!(challenge.schema, BROWSER_CHALLENGE_SCHEMA);
        let nonce = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &challenge.host_nonce,
        )
        .unwrap();
        assert_eq!(nonce.len(), 32);
        assert_ne!(challenge, BrowserChallenge::fresh().expect("nonce"));
    }

    #[test]
    fn the_envelope_is_tagged_snake_case() {
        let json = serde_json::to_value(AppMessage::<(), ()>::TakeNotice).unwrap();
        assert_eq!(json, serde_json::json!({ "type": "take_notice" }));
        let json = serde_json::to_value(AppHostMessage::<(), (), ()>::Failure {
            message: "no".into(),
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "failure", "message": "no" })
        );
    }
}
