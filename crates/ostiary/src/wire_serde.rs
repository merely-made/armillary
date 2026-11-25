// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! `Deserialize` for the two envelopes, with the derived shape: a `type` tag
//! beside the variant's fields. Serde's internally tagged enums buffer the
//! item and report it human-readable, so a payload inside could not tell it
//! arrived as CBOR. Here each field is read from the format itself. As the
//! derive did, keys the variant does not name are ignored.

use serde::Deserialize;
use serde::de::{Deserializer, Error};

use super::{AppHostMessage, AppMessage, BrowserChallenge};
use crate::app_admission::{AppAdmissionError, AppId};

/// A field that is present, even as `null`, is `Some`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn required<T, E: Error>(field: Option<T>, name: &'static str) -> Result<T, E> {
    field.ok_or_else(|| E::missing_field(name))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum AppKind {
    Connect,
    Request,
    TakeNotice,
    WaitNotice,
    Call,
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "Request: Deserialize<'de>, Call: Deserialize<'de>"))]
struct AppFields<Request, Call> {
    #[serde(rename = "type")]
    kind: AppKind,
    schema: Option<String>,
    host_nonce: Option<String>,
    client_nonce: Option<String>,
    #[serde(default, deserialize_with = "present")]
    request: Option<Request>,
    id: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    call: Option<Call>,
}

impl<'de, Request, Call> Deserialize<'de> for AppMessage<Request, Call>
where
    Request: Deserialize<'de>,
    Call: Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let f = AppFields::<Request, Call>::deserialize(deserializer)?;
        Ok(match f.kind {
            AppKind::Connect => Self::Connect {
                schema: required(f.schema, "schema")?,
                host_nonce: required(f.host_nonce, "host_nonce")?,
                client_nonce: required(f.client_nonce, "client_nonce")?,
            },
            AppKind::Request => Self::Request {
                request: required(f.request, "request")?,
            },
            AppKind::TakeNotice => Self::TakeNotice,
            AppKind::WaitNotice => Self::WaitNotice,
            AppKind::Call => Self::Call {
                id: required(f.id, "id")?,
                call: required(f.call, "call")?,
            },
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum HostKind {
    Challenge,
    Connected,
    Response,
    Notice,
    Answer,
    Failure,
    Refused,
}

#[derive(Deserialize)]
#[serde(bound(
    deserialize = "Response: Deserialize<'de>, Notice: Deserialize<'de>, Answer: Deserialize<'de>"
))]
struct HostFields<Response, Notice, Answer> {
    #[serde(rename = "type")]
    kind: HostKind,
    challenge: Option<BrowserChallenge>,
    app: Option<AppId>,
    session: Option<String>,
    #[serde(default, deserialize_with = "present")]
    response: Option<Response>,
    #[serde(default, deserialize_with = "present")]
    notice: Option<Option<Notice>>,
    id: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    answer: Option<Answer>,
    message: Option<String>,
    refusal: Option<AppAdmissionError>,
}

impl<'de, Response, Notice, Answer> Deserialize<'de> for AppHostMessage<Response, Notice, Answer>
where
    Response: Deserialize<'de>,
    Notice: Deserialize<'de>,
    Answer: Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let f = HostFields::<Response, Notice, Answer>::deserialize(deserializer)?;
        Ok(match f.kind {
            HostKind::Challenge => Self::Challenge {
                challenge: required(f.challenge, "challenge")?,
            },
            HostKind::Connected => Self::Connected {
                app: required(f.app, "app")?,
                session: required(f.session, "session")?,
            },
            HostKind::Response => Self::Response {
                response: required(f.response, "response")?,
            },
            HostKind::Notice => Self::Notice {
                notice: required(f.notice, "notice")?,
            },
            HostKind::Answer => Self::Answer {
                id: required(f.id, "id")?,
                answer: required(f.answer, "answer")?,
            },
            HostKind::Failure => Self::Failure {
                message: required(f.message, "message")?,
            },
            HostKind::Refused => Self::Refused {
                refusal: required(f.refusal, "refusal")?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{
        read_cbor_message, read_native_message, write_cbor_message, write_native_message,
    };
    use serde::Serialize;

    /// Records whether the format it crossed was human-readable.
    #[derive(Clone, Debug, PartialEq)]
    struct Probe(bool);

    impl Serialize for Probe {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let readable = serializer.is_human_readable();
            serializer.serialize_bool(readable)
        }
    }

    impl<'de> Deserialize<'de> for Probe {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let readable = deserializer.is_human_readable();
            if bool::deserialize(deserializer)? != readable {
                return Err(Error::custom("written and read in different formats"));
            }
            Ok(Probe(readable))
        }
    }

    fn cbor<T: Serialize + serde::de::DeserializeOwned>(message: &T) -> T {
        let mut wire = Vec::new();
        write_cbor_message(&mut wire, message).unwrap();
        read_cbor_message(&mut wire.as_slice()).unwrap().unwrap()
    }

    fn json<T: Serialize + serde::de::DeserializeOwned>(message: &T) -> T {
        let mut wire = Vec::new();
        write_native_message(&mut wire, message).unwrap();
        read_native_message(&mut wire.as_slice()).unwrap().unwrap()
    }

    #[test]
    fn payloads_see_the_binary_format_through_cbor_and_text_through_json() {
        type Host = AppHostMessage<Probe, Probe, Probe>;
        let messages: [Host; 3] = [
            Host::Response {
                response: Probe(false),
            },
            Host::Notice {
                notice: Some(Probe(false)),
            },
            Host::Answer {
                id: 3,
                answer: Probe(false),
            },
        ];
        for message in &messages {
            assert_eq!(&cbor(message), message);
        }
        // Positive controls: serde's own internally tagged enum loses the
        // binary format on the way in, and the probe tells the formats apart.
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Derived {
            Response { response: Probe },
        }
        let mut wire = Vec::new();
        write_cbor_message(
            &mut wire,
            &Derived::Response {
                response: Probe(false),
            },
        )
        .unwrap();
        assert!(read_cbor_message::<_, Derived>(&mut wire.as_slice()).is_err());
        let readable = json(&Host::Response {
            response: Probe(true),
        });
        assert_eq!(
            readable,
            Host::Response {
                response: Probe(true)
            }
        );
        type App = AppMessage<Probe, Probe>;
        for message in [
            App::Request {
                request: Probe(false),
            },
            App::Call {
                id: 1,
                call: Probe(false),
            },
        ] {
            assert_eq!(cbor(&message), message);
        }
        assert_eq!(
            json(&App::Call {
                id: 1,
                call: Probe(true)
            }),
            App::Call {
                id: 1,
                call: Probe(true)
            }
        );
    }

    #[test]
    fn every_variant_crosses_both_frames_unchanged() {
        type Host = AppHostMessage<String, u32, Option<bool>>;
        let host: Vec<Host> = vec![
            Host::Challenge {
                challenge: BrowserChallenge {
                    schema: "s".into(),
                    host_nonce: "n".into(),
                },
            },
            Host::Connected {
                app: AppId::new("knot"),
                session: "s1".into(),
            },
            Host::Response {
                response: "r".into(),
            },
            Host::Notice { notice: None },
            Host::Notice { notice: Some(4) },
            Host::Answer {
                id: 9,
                answer: None,
            },
            Host::Failure {
                message: "no".into(),
            },
            Host::Refused {
                refusal: AppAdmissionError::NotAllowed(AppId::new("woodshed")),
            },
        ];
        for message in &host {
            assert_eq!(&cbor(message), message);
            assert_eq!(&json(message), message);
        }
        type App = AppMessage<(), ()>;
        let app: Vec<App> = vec![
            App::Connect {
                schema: "c".into(),
                host_nonce: "h".into(),
                client_nonce: "k".into(),
            },
            App::Request { request: () },
            App::TakeNotice,
            App::WaitNotice,
            App::Call { id: 2, call: () },
        ];
        for message in &app {
            assert_eq!(&cbor(message), message);
            assert_eq!(&json(message), message);
        }
    }

    #[test]
    fn a_missing_field_or_unknown_type_is_refused_and_other_keys_are_ignored() {
        let missing: Result<AppHostMessage<(), (), ()>, _> =
            serde_json::from_str(r#"{"type":"answer","id":1}"#);
        assert!(missing.is_err());
        let unknown: Result<AppMessage<(), ()>, _> = serde_json::from_str(r#"{"type":"shout"}"#);
        assert!(unknown.is_err());
        let extra: AppMessage<(), ()> =
            serde_json::from_str(r#"{"type":"take_notice","later":1}"#).unwrap();
        assert_eq!(extra, AppMessage::TakeNotice);
    }
}
