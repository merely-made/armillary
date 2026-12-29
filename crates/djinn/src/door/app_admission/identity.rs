use super::{AllowedAppRoutes, AppId, LaunchHandle};
#[cfg(feature = "door-serve")]
use super::{AppAdmissionError, AppRequest};
#[cfg(feature = "door-serve")]
use ostiary::declaration::IdentityBasis;

impl AllowedAppRoutes {
    pub fn begin_launch(&mut self, handle: LaunchHandle, app: AppId) {
        #[cfg(feature = "door-serve")]
        self.children.remove(&handle);
        self.launches.insert(handle, app);
    }

    pub fn end_launch(&mut self, handle: &LaunchHandle) {
        #[cfg(feature = "door-serve")]
        self.children.remove(handle);
        self.launches.remove(handle);
    }

    #[cfg(all(feature = "door-serve", any(unix, test)))]
    pub(crate) fn begin_child(&mut self, handle: LaunchHandle, app: AppId, pid: u32) {
        self.begin_launch(handle, app);
        self.children.insert(handle, pid);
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
    /// For doors carrying personal data an image or a claimed app id isn't
    /// a launch. Require the actual child, even for a previously approved app.
    pub fn identify_launched(
        &self,
        request: &AppRequest,
        connected: Option<&peer_facts::Connected>,
    ) -> Result<IdentityBasis, AppAdmissionError> {
        let launched = connected.is_some_and(|peer| match &peer.peer {
            peer_facts::Peer::Windows { .. } => peer.process()
                .and_then(|key| self.processes.get(&key)) == Some(&request.app),
            peer_facts::Peer::Unix { pid: Some(pid), .. } => {
                *pid > 0 && request.launch.as_ref().is_some_and(|handle| {
                    self.children.get(handle) == Some(&(*pid as u32))
                        && self.launches.get(handle) == Some(&request.app)
                })
            }
            _ => false,
        });
        if launched {
            Ok(IdentityBasis::Launched)
        } else {
            Err(AppAdmissionError::IdentityMismatch {
                app: request.app.clone(),
                expected: "a process Djinn launched for this application".into(),
            })
        }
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
                if request.launch.as_ref().is_some_and(|handle| self.children.contains_key(handle)) {
                    return self.identify_launched(request, connected);
                }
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
