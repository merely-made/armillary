//! Live launch admissions. Dropping a sender wakes the serving loop even
//! if the grant is put back before the next request or notice arrives.
use super::*;
use peer_facts::Connected;
use tokio::sync::oneshot;

#[derive(Debug)]
pub(super) struct Session {
    request: AppRequest,
    peer: Connected,
    grant: Option<AppGrant>,
    ended: oneshot::Sender<()>,
}

impl Session {
    pub(super) fn current(&self, routes: &AllowedAppRoutes) -> bool {
        !self.ended.is_closed()
            && self.grant.as_ref() == routes.app_grant(&self.request.app)
            && routes.identify_launched(&self.request, Some(&self.peer)).is_ok()
            && routes.admit(&self.request).is_ok()
    }
}

impl AppRouteGrants {
    /// Check a fresh policy after reading the hello. Compare it with the one
    /// used to resolve the route, then register before releasing the read lock.
    /// The receiver closing permanently ends this admission.
    pub fn watch_launch(
        &self,
        request: &AppRequest,
        peer: Option<&Connected>,
        resolved: &AllowedAppRoutes,
    ) -> Result<oneshot::Receiver<()>, AppAdmissionError> {
        let routes = self.routes.read().expect("app grants are never poisoned");
        routes.identify_launched(request, peer)?;
        let route = routes.admit(request)?;
        if routes.app_grant(&request.app) != resolved.app_grant(&request.app)
            || route != resolved.admit(request)?
        {
            return Err(AppAdmissionError::NotAllowed(request.app.clone()));
        }
        let (ended, changed) = oneshot::channel();
        let mut sessions = self.sessions.lock().expect("launch sessions");
        sessions.retain(|s| !s.ended.is_closed());
        sessions.push(Session {
            request: request.clone(),
            peer: peer.expect("a launch has a connected peer").clone(),
            grant: routes.app_grant(&request.app).cloned(),
            ended,
        });
        Ok(changed)
    }
}
