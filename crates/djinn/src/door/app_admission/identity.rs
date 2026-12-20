use super::{AllowedAppRoutes, AppId, LaunchHandle};
#[cfg(feature = "door-serve")]
use super::{AppAdmissionError, AppRequest};
#[cfg(feature = "door-serve")]
use ostiary::declaration::IdentityBasis;

impl AllowedAppRoutes {
    pub fn begin_launch(&mut self, handle: LaunchHandle, app: AppId) {
        self.launches.insert(handle, app);
    }

    pub fn end_launch(&mut self, handle: &LaunchHandle) {
        self.launches.remove(handle);
    }

    pub fn identify_launch(&self, handle: &LaunchHandle) -> Option<&AppId> {
        self.launches.get(handle)
    }

    #[cfg(feature = "door-serve")]
    pub fn begin_process(&mut self, process: peer_facts::ProcessKey, app: AppId) {
        self.processes.insert(process, app);
    }

    #[cfg(feature = "door-serve")]
    pub fn end_process(&mut self, process: &peer_facts::ProcessKey) {
        self.processes.remove(process);
    }

    pub fn launch_count(&self) -> usize {
        #[cfg(feature = "door-serve")]
        let processes = self.processes.len();
        #[cfg(not(feature = "door-serve"))]
        let processes = 0;
        self.launches.len() + processes
    }

    #[cfg(feature = "door-serve")]
    pub fn identify(
        &self,
        request: &AppRequest,
        connected: Option<&peer_facts::Connected>,
    ) -> Result<IdentityBasis, AppAdmissionError> {
        let Some(pinned) = self
            .grants
            .get(&request.app)
            .and_then(|grant| grant.identity.as_ref())
        else {
            return Ok(IdentityBasis::Development);
        };
        let mismatch = |expected: String| AppAdmissionError::IdentityMismatch {
            app: request.app.clone(),
            expected,
        };
        if cfg!(target_os = "macos") {
            if let Some(signed) = &pinned.macos {
                return match connected
                    .is_some_and(|c| c.signed_as(&signed.team, &signed.identifier))
                {
                    true => Ok(IdentityBasis::Signed {
                        team: signed.team.clone(),
                        identifier: signed.identifier.clone(),
                    }),
                    false => Err(mismatch(format!(
                        "code signed by {} as {}",
                        signed.team, signed.identifier
                    ))),
                };
            }
        }
        if cfg!(windows) {
            if let Some(windows) = &pinned.windows {
                let launched = connected
                    .and_then(|c| c.process())
                    .and_then(|process| self.processes.get(&process));
                if launched == Some(&request.app) {
                    return Ok(IdentityBasis::Launched);
                }
                let image = connected.and_then(|c| match &c.peer {
                    peer_facts::Peer::Windows { image, .. } => image.clone(),
                    _ => None,
                });
                return match image.filter(|image| windows.matches(image)) {
                    Some(image) => Ok(IdentityBasis::WindowsImage { image }),
                    None => Err(mismatch(format!(
                        "the executable {} or a process Djinn launched",
                        windows.image
                    ))),
                };
            }
        }
        if cfg!(target_os = "linux") {
            if pinned.linux.is_some() {
                let launched = request
                    .launch
                    .as_ref()
                    .and_then(|handle| self.launches.get(handle));
                return match launched == Some(&request.app) {
                    true => Ok(IdentityBasis::Launched),
                    false => Err(mismatch("a process Djinn launched".into())),
                };
            }
        }
        Ok(IdentityBasis::Development)
    }
}
