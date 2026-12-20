use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Peer {
    Unix {
        uid: u32,
        gid: u32,
        pid: Option<i32>,
    },
    Windows {
        sid: String,
        pid: u32,
        #[serde(default)]
        image: Option<String>,
    },
    Signed {
        team: String,
        identifier: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_sha1: Option<String>,
    },
}

impl Peer {
    pub fn account(&self) -> String {
        match self {
            Self::Unix { uid, .. } => format!("uid:{uid}"),
            Self::Windows { sid, .. } => format!("sid:{sid}"),
            Self::Signed {
                team, identifier, ..
            } => format!("signed:{team}:{identifier}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedIdentity {
    pub team: String,
    pub identifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha1: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProcessKey {
    pub pid: u32,
    pub created: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeToken {
    pub user: String,
    pub session: u32,
    pub integrity: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_container: Option<String>,
}

impl PipeToken {
    pub const MEDIUM: u32 = 0x2000;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connected {
    pub peer: Peer,
    #[cfg(target_os = "macos")]
    audit_token: Option<[u8; 32]>,
    #[cfg(windows)]
    process: Option<ProcessKey>,
    #[cfg(windows)]
    token: Option<PipeToken>,
}

impl Connected {
    pub fn from_peer(peer: Peer) -> Self {
        Self {
            peer,
            #[cfg(target_os = "macos")]
            audit_token: None,
            #[cfg(windows)]
            process: None,
            #[cfg(windows)]
            token: None,
        }
    }

    #[cfg(windows)]
    pub fn pipe_client(handle: windows::HANDLE, connected_at: u64) -> std::io::Result<Self> {
        let (process, image) = windows::pipe_client_process(handle, connected_at)?;
        let token = windows::pipe_token(handle)?;
        Ok(Self {
            peer: Peer::Windows {
                sid: token.user.clone(),
                pid: process.pid,
                image,
            },
            process: Some(process),
            token: Some(token),
        })
    }

    pub fn token(&self) -> Option<&PipeToken> {
        #[cfg(windows)]
        {
            self.token.as_ref()
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    pub fn process(&self) -> Option<ProcessKey> {
        #[cfg(windows)]
        {
            self.process
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    #[cfg(unix)]
    pub fn unix(fd: std::os::fd::RawFd) -> std::io::Result<Self> {
        Ok(Self {
            peer: unix_peer(fd)?,
            #[cfg(target_os = "macos")]
            audit_token: macos::audit_token(fd),
        })
    }

    pub fn signed_as(&self, team: &str, identifier: &str) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.audit_token
                .as_ref()
                .is_some_and(|token| macos::satisfies(token, team, identifier))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (team, identifier);
            false
        }
    }
}

#[cfg(target_os = "macos")]
pub fn signed_peer(fd: std::os::fd::RawFd, candidates: &[SignedIdentity]) -> Option<Peer> {
    let token = macos::audit_token(fd)?;
    candidates.iter().find_map(|c| {
        macos::signer(&token, c).map(|certificate| Peer::Signed {
            team: c.team.clone(),
            identifier: c.identifier.clone(),
            certificate_sha1: Some(certificate),
        })
    })
}

#[cfg(target_os = "macos")]
mod macos;

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{effective_uid, unix_peer};

#[cfg(windows)]
pub use windows::{
    current_user_sid, pipe_client_peer, pipe_server_peer, process_image, process_key, service_sid,
    system_time,
};

#[cfg(windows)]
mod windows;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_has_a_stable_account_and_wire_shape() {
        let unix = Peer::Unix {
            uid: 501,
            gid: 20,
            pid: Some(7),
        };
        assert_eq!(unix.account(), "uid:501");
        let signed = Peer::Signed {
            team: "T".into(),
            identifier: "i".into(),
            certificate_sha1: None,
        };
        assert_eq!(signed.account(), "signed:T:i");
        let json = serde_json::to_value(&unix).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"kind": "unix", "uid": 501, "gid": 20, "pid": 7})
        );
        assert_eq!(serde_json::from_value::<Peer>(json).unwrap(), unix);
    }

    #[test]
    fn certificate_facts_and_requirements_preserve_legacy_wire_values() {
        let legacy = serde_json::json!({"kind": "signed", "team": "T", "identifier": "i"});
        let peer: Peer = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(serde_json::to_value(&peer).unwrap(), legacy);
        let fingerprint = "a".repeat(40);
        let signed =
            serde_json::json!({"team": "T", "identifier": "i", "certificate_sha1": fingerprint});
        let requirement: SignedIdentity = serde_json::from_value(signed.clone()).unwrap();
        assert_eq!(serde_json::to_value(requirement).unwrap(), signed);
        let peer = Peer::Signed {
            team: "T".into(),
            identifier: "i".into(),
            certificate_sha1: Some(fingerprint),
        };
        assert_eq!(
            serde_json::from_value::<Peer>(serde_json::to_value(&peer).unwrap()).unwrap(),
            peer
        );
        assert_eq!(peer.account(), "signed:T:i");
    }

    #[cfg(unix)]
    #[test]
    fn the_os_reports_the_peer_not_the_message() {
        use std::os::fd::AsRawFd;
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        match unix_peer(a.as_raw_fd()).unwrap() {
            Peer::Unix { uid, pid, .. } => {
                assert_eq!(uid, effective_uid());
                if let Some(pid) = pid {
                    assert_eq!(pid as u32, std::process::id());
                }
            }
            other => panic!("unexpected peer {other:?}"),
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn an_unsigned_peer_never_passes_as_a_signed_identity() {
        use std::os::fd::AsRawFd;
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        let connected = Connected::unix(a.as_raw_fd()).unwrap();
        assert!(!connected.signed_as("ABCDE12345", "com.merely.knot"));
        assert!(
            !Connected::from_peer(connected.peer.clone())
                .signed_as("ABCDE12345", "com.merely.knot")
        );
        let candidates = [SignedIdentity {
            team: "ABCDE12345".into(),
            identifier: "com.merely.djinn.custodian".into(),
            certificate_sha1: None,
        }];
        assert!(signed_peer(a.as_raw_fd(), &candidates).is_none());
        let injected = [SignedIdentity {
            team: "X\" or anchor apple".into(),
            identifier: "y".into(),
            certificate_sha1: None,
        }];
        assert!(
            signed_peer(a.as_raw_fd(), &injected).is_none(),
            "requirement text cannot be injected"
        );
    }
}
