use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::app_admission::{AppId, AppRouteId};

mod authority;
mod operation;
pub use authority::{AppAuthority, AuthorityRefusal};
pub use operation::CustodyOperation;

pub const MAX_DECLARED_NAME: usize = 1024;
pub const MAX_DECLARED_ENTRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamePattern {
    Exact(String),
    Prefix(String),
}

impl NamePattern {
    pub fn exact(name: impl Into<String>) -> Self {
        Self::Exact(name.into())
    }

    pub fn prefix(prefix: impl Into<String>) -> Self {
        Self::Prefix(prefix.into())
    }

    pub fn matches(&self, name: &str) -> bool {
        self.matches_bytes(name.as_bytes())
    }

    pub fn matches_bytes(&self, bytes: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => bytes == exact.as_bytes(),
            Self::Prefix(prefix) => {
                bytes.len() > prefix.len() && bytes.starts_with(prefix.as_bytes())
            }
        }
    }

    fn text(&self) -> &str {
        match self {
            Self::Exact(text) | Self::Prefix(text) => text,
        }
    }

    fn validate(&self) -> Result<(), DeclarationError> {
        let text = self.text();
        if text.is_empty()
            || text.len() > MAX_DECLARED_NAME
            || text.chars().any(char::is_whitespace)
        {
            return Err(DeclarationError::InvalidName(
                text.chars().take(64).collect(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaltSource {
    Persona,
    Wallet,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaltPattern {
    Exact(String),
    Prefix(String),
    DelegationScope(String),
}

pub fn delegation_scope_prefix(domain: &str) -> Vec<u8> {
    const SIGNING_KEY_TAG: &[u8] = b"personae/delegation-signing-key/v1";
    let mut bytes = Vec::with_capacity(16 + SIGNING_KEY_TAG.len() + domain.len());
    bytes.extend_from_slice(&(SIGNING_KEY_TAG.len() as u64).to_le_bytes());
    bytes.extend_from_slice(SIGNING_KEY_TAG);
    bytes.extend_from_slice(&(domain.len() as u64).to_le_bytes());
    bytes.extend_from_slice(domain.as_bytes());
    bytes
}

impl SaltPattern {
    fn matches(&self, salt: &[u8]) -> bool {
        match self {
            Self::Exact(text) => NamePattern::Exact(text.clone()).matches_bytes(salt),
            Self::Prefix(text) => NamePattern::Prefix(text.clone()).matches_bytes(salt),
            Self::DelegationScope(domain) => {
                let prefix = delegation_scope_prefix(domain);
                salt.len() > prefix.len() && salt.starts_with(&prefix)
            }
        }
    }

    fn validate(&self) -> Result<(), DeclarationError> {
        match self {
            Self::Exact(text) => NamePattern::Exact(text.clone()).validate(),
            Self::Prefix(text) | Self::DelegationScope(text) => {
                NamePattern::Prefix(text.clone()).validate()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaltUse {
    pub source: SaltSource,
    pub name: SaltPattern,
}

impl SaltUse {
    pub fn persona(name: SaltPattern) -> Self {
        Self {
            source: SaltSource::Persona,
            name,
        }
    }

    pub fn wallet(name: SaltPattern) -> Self {
        Self {
            source: SaltSource::Wallet,
            name,
        }
    }

    fn covers(&self, source: SaltSource, salt: &[u8]) -> bool {
        self.source == source && self.name.matches(salt)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EpochUse {
    pub context: String,
    pub device_bound: bool,
    pub secret: bool,
}

impl EpochUse {
    pub fn secret(context: impl Into<String>, device_bound: bool) -> Self {
        Self {
            context: context.into(),
            device_bound,
            secret: true,
        }
    }

    pub fn public(context: impl Into<String>, device_bound: bool) -> Self {
        Self {
            context: context.into(),
            device_bound,
            secret: false,
        }
    }

    pub fn covers(&self, context: &str, device_bound: bool, public_only: bool) -> bool {
        self.context == context && self.device_bound == device_bound && (self.secret || public_only)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustodyUse {
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub operations: BTreeSet<CustodyOperation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub epoch: Vec<EpochUse>,
    #[serde(alias = "salts", skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SaltUse>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub acts: Vec<SaltUse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_scope: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub device_labels: Vec<NamePattern>,
}

impl CustodyUse {
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
            && self.epoch.is_empty()
            && self.secrets.is_empty()
            && self.acts.is_empty()
            && self.payload_scope.is_none()
            && self.device_labels.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfferedProjection {
    pub route: AppRouteId,
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppDeclaration {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<NamePattern>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub offers: Vec<OfferedProjection>,
    #[serde(skip_serializing_if = "CustodyUse::is_empty")]
    pub custody: CustodyUse,
}

impl AppDeclaration {
    pub fn declares_route(&self, route: &AppRouteId) -> bool {
        self.routes
            .iter()
            .any(|pattern| pattern.matches(route.as_str()))
    }

    pub fn offer(&self, route: &AppRouteId) -> Option<&OfferedProjection> {
        self.offers.iter().find(|offer| &offer.route == route)
    }

    pub fn validate(&self) -> Result<(), DeclarationError> {
        if self.routes.len() > MAX_DECLARED_ENTRIES
            || self.offers.len() > MAX_DECLARED_ENTRIES
            || self.custody.epoch.len() > MAX_DECLARED_ENTRIES
            || self.custody.secrets.len() > MAX_DECLARED_ENTRIES
            || self.custody.acts.len() > MAX_DECLARED_ENTRIES
            || self.custody.device_labels.len() > MAX_DECLARED_ENTRIES
        {
            return Err(DeclarationError::TooLarge);
        }
        for pattern in self.routes.iter().chain(&self.custody.device_labels) {
            pattern.validate()?;
        }
        for offer in &self.offers {
            AppRouteId::new(offer.route.as_str()).map_err(|_| {
                DeclarationError::InvalidName(offer.route.as_str().chars().take(64).collect())
            })?;
            if offer.route.as_str().len() > MAX_DECLARED_NAME
                || offer.label.len() > MAX_DECLARED_NAME
            {
                return Err(DeclarationError::TooLarge);
            }
        }
        for epoch in &self.custody.epoch {
            NamePattern::Exact(epoch.context.clone()).validate()?;
        }
        if let Some(scope) = &self.custody.payload_scope {
            NamePattern::Exact(scope.clone()).validate()?;
        }
        self.custody
            .secrets
            .iter()
            .chain(&self.custody.acts)
            .try_for_each(|used| used.name.validate())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CustodyGrant {
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub operations: BTreeSet<CustodyOperation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub epoch: Vec<NamePattern>,
    #[serde(alias = "salts", skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SaltUse>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub acts: Vec<SaltUse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_scope: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub device_labels: Vec<NamePattern>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppIdentity {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macos: Option<SignedAppIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows: Option<WindowsAppIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux: Option<LinuxLaunch>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAppIdentity {
    pub team: String,
    pub identifier: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsAppIdentity {
    pub image: String,
}

impl WindowsAppIdentity {
    pub fn matches(&self, image: &str) -> bool {
        let normal = |path: &str| path.replace('/', "\\").to_lowercase();
        normal(&self.image) == normal(image)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxLaunch {
    pub executable: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "basis", rename_all = "snake_case")]
pub enum IdentityBasis {
    Development,
    Signed { team: String, identifier: String },
    WindowsImage { image: String },
    Launched,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppGrant {
    pub app: AppId,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<NamePattern>,
    #[serde(default)]
    pub custody: CustodyGrant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<AppIdentity>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub agent: bool,
}

impl AppGrant {
    pub fn new(app: AppId) -> Self {
        Self {
            app,
            routes: Vec::new(),
            custody: CustodyGrant::default(),
            identity: None,
            agent: false,
        }
    }

    pub fn grants_route(&self, route: &AppRouteId) -> bool {
        self.routes
            .iter()
            .any(|pattern| pattern.matches(route.as_str()))
    }

    pub fn validate(&self) -> Result<(), DeclarationError> {
        if self.app.as_str().is_empty() || self.app.as_str().len() > MAX_DECLARED_NAME {
            return Err(DeclarationError::InvalidName(
                self.app.as_str().chars().take(64).collect(),
            ));
        }
        if self.routes.len() > MAX_DECLARED_ENTRIES
            || self.custody.epoch.len() > MAX_DECLARED_ENTRIES
            || self.custody.secrets.len() > MAX_DECLARED_ENTRIES
            || self.custody.acts.len() > MAX_DECLARED_ENTRIES
            || self.custody.device_labels.len() > MAX_DECLARED_ENTRIES
        {
            return Err(DeclarationError::TooLarge);
        }
        self.routes
            .iter()
            .chain(&self.custody.epoch)
            .chain(&self.custody.device_labels)
            .try_for_each(NamePattern::validate)?;
        if let Some(scope) = &self.custody.payload_scope {
            NamePattern::Exact(scope.clone()).validate()?;
        }
        self.custody
            .secrets
            .iter()
            .chain(&self.custody.acts)
            .try_for_each(|used| used.name.validate())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum DeclarationError {
    #[error("a declared name is empty, too long or contains whitespace: {0:?}")]
    InvalidName(String),
    #[error("a declaration or grant list exceeds its bound")]
    TooLarge,
}

#[cfg(test)]
mod tests;
