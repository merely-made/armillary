use super::{
    AppDeclaration, AppGrant, CustodyOperation, NamePattern, OfferedProjection, SaltSource, SaltUse,
};
use crate::app_admission::{AppId, AppRouteId};

fn salt_display(salt: &[u8]) -> String {
    let text = String::from_utf8_lossy(salt);
    let mut shown: String = text.chars().take(64).collect();
    if text.chars().count() > 64 {
        shown.push('…');
    }
    shown
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityRefusal {
    #[error("{app} did not declare {what}")]
    Undeclared { app: AppId, what: String },
    #[error("{app} declared {what}, but the owner has not granted it")]
    NotGranted { app: AppId, what: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppAuthority {
    declaration: AppDeclaration,
    grant: AppGrant,
}

impl AppAuthority {
    pub fn new(declaration: AppDeclaration, grant: AppGrant) -> Self {
        Self { declaration, grant }
    }

    pub fn app(&self) -> &AppId {
        &self.grant.app
    }

    pub fn declaration(&self) -> &AppDeclaration {
        &self.declaration
    }

    pub fn grant(&self) -> &AppGrant {
        &self.grant
    }

    pub fn custody_operation(&self, operation: CustodyOperation) -> Result<(), AuthorityRefusal> {
        let what = || format!("the custody operation {}", operation.name());
        if !self.declaration.custody.operations.contains(&operation) {
            return Err(self.undeclared(what()));
        }
        if !self.grant.custody.operations.contains(&operation) {
            return Err(self.not_granted(what()));
        }
        Ok(())
    }

    pub fn epoch(
        &self,
        context: &str,
        device_bound: bool,
        public_only: bool,
    ) -> Result<(), AuthorityRefusal> {
        let what = || {
            let half = if public_only { "public key" } else { "secret" };
            let bound = if device_bound { "device-bound " } else { "" };
            format!("the {bound}epoch {half} of {context}")
        };
        if !self
            .declaration
            .custody
            .epoch
            .iter()
            .any(|declared| declared.covers(context, device_bound, public_only))
        {
            return Err(self.undeclared(what()));
        }
        if !self
            .grant
            .custody
            .epoch
            .iter()
            .any(|pattern| pattern.matches(context))
        {
            return Err(self.not_granted(what()));
        }
        Ok(())
    }

    pub fn salt(
        &self,
        source: SaltSource,
        salt: &[u8],
        secret: bool,
    ) -> Result<(), AuthorityRefusal> {
        let what = || {
            let root = match source {
                SaltSource::Persona => "persona",
                SaltSource::Wallet => "wallet",
            };
            let act = if secret {
                "secret"
            } else {
                "signature with"
            };
            format!("the {act} {root} key {}", salt_display(salt))
        };
        let names = |uses: &[SaltUse]| uses.iter().any(|used| used.covers(source, salt));
        let covered = |secrets: &[SaltUse], acts: &[SaltUse]| {
            if secret { names(secrets) } else { names(acts) }
        };
        let declared = &self.declaration.custody;
        if !covered(&declared.secrets, &declared.acts)
            || (names(&declared.secrets) && names(&declared.acts))
        {
            return Err(self.undeclared(what()));
        }
        if !covered(&self.grant.custody.secrets, &self.grant.custody.acts) {
            return Err(self.not_granted(what()));
        }
        Ok(())
    }

    pub fn device_label(&self, label: &[u8]) -> Result<(), AuthorityRefusal> {
        let what = || format!("the device key {}", salt_display(label));
        let covered = |patterns: &[NamePattern]| patterns.iter().any(|p| p.matches_bytes(label));
        if !covered(&self.declaration.custody.device_labels) {
            return Err(self.undeclared(what()));
        }
        if !covered(&self.grant.custody.device_labels) {
            return Err(self.not_granted(what()));
        }
        Ok(())
    }

    pub fn payload_scope(&self) -> Result<&str, AuthorityRefusal> {
        let what = || "a retained-content seal scope".to_string();
        let declared = self
            .declaration
            .custody
            .payload_scope
            .as_deref()
            .ok_or_else(|| self.undeclared(what()))?;
        match self.grant.custody.payload_scope.as_deref() {
            Some(granted) if granted == declared => Ok(declared),
            _ => Err(self.not_granted(format!("the seal scope {declared}"))),
        }
    }

    pub fn offer(&self, route: &AppRouteId) -> Result<&OfferedProjection, AuthorityRefusal> {
        self.declaration
            .offer(route)
            .ok_or_else(|| self.undeclared(format!("the offered projection {route}")))
    }

    fn undeclared(&self, what: String) -> AuthorityRefusal {
        AuthorityRefusal::Undeclared {
            app: self.grant.app.clone(),
            what,
        }
    }

    fn not_granted(&self, what: String) -> AuthorityRefusal {
        AuthorityRefusal::NotGranted {
            app: self.grant.app.clone(),
            what,
        }
    }
}
