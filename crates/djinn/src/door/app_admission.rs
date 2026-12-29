use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ostiary::app_admission::{
    APP_IDENTITY_ROUTE, AppAdmissionError, AppId, AppRequest, AppRouteId, LaunchHandle,
};
use ostiary::declaration::{AppAuthority, AppGrant, NamePattern};
use ostiary::route::ResidentEndpointRoute;

mod identity;
#[cfg(feature = "door-serve")]
mod lifetime;

const DEFAULT_IDENTITY_NOTICE_POLL: Duration = Duration::from_millis(50);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedAppRoutes {
    routes: BTreeMap<AppId, BTreeMap<AppRouteId, ResidentEndpointRoute>>,
    defaults: BTreeMap<AppRouteId, ResidentEndpointRoute>,
    denied: BTreeSet<(AppId, AppRouteId)>,
    grants: BTreeMap<AppId, AppGrant>,
    agents_closed: Vec<NamePattern>,
    served: BTreeMap<AppRouteId, ResidentEndpointRoute>,
    launches: BTreeMap<LaunchHandle, AppId>,
    #[cfg(feature = "door-serve")]
    children: BTreeMap<LaunchHandle, u32>,
    #[cfg(feature = "door-serve")]
    processes: BTreeMap<peer_facts::ProcessKey, AppId>,
}

impl Default for AllowedAppRoutes {
    fn default() -> Self {
        Self::none()
    }
}

impl AllowedAppRoutes {
    pub fn new(grants: impl IntoIterator<Item = (AppId, ResidentEndpointRoute)>) -> Self {
        let mut allowed = Self::none();
        for (app, route) in grants {
            allowed.grant(app, route);
        }
        allowed
    }

    pub fn grant(&mut self, app: AppId, route: ResidentEndpointRoute) {
        let id = AppRouteId::new(route.id())
            .expect("ResidentEndpointRoute has already validated its id");
        self.routes.entry(app).or_default().insert(id, route);
    }

    pub fn identity_for(app: AppId) -> Self {
        Self::new([(
            app,
            ResidentEndpointRoute::new(APP_IDENTITY_ROUTE, DEFAULT_IDENTITY_NOTICE_POLL)
                .expect("the identity route is valid"),
        )])
    }

    pub fn identity_route() -> ResidentEndpointRoute {
        ResidentEndpointRoute::new(APP_IDENTITY_ROUTE, DEFAULT_IDENTITY_NOTICE_POLL)
            .expect("the identity route is valid")
    }

    pub fn none() -> Self {
        Self {
            routes: BTreeMap::new(),
            defaults: BTreeMap::new(),
            denied: BTreeSet::new(),
            grants: BTreeMap::new(),
            agents_closed: Vec::new(),
            served: BTreeMap::new(),
            launches: BTreeMap::new(),
            #[cfg(feature = "door-serve")]
            children: BTreeMap::new(),
            #[cfg(feature = "door-serve")]
            processes: BTreeMap::new(),
        }
    }

    pub fn admit(&self, request: &AppRequest) -> Result<ResidentEndpointRoute, AppAdmissionError> {
        match &request.declaration {
            Some(declaration) => {
                if !self.grants.contains_key(&request.app)
                    && !self.routes.contains_key(&request.app)
                {
                    return Err(AppAdmissionError::NotAllowed(request.app.clone()));
                }
                if !declaration.declares_route(&request.route) {
                    return Err(AppAdmissionError::RouteUndeclared {
                        app: request.app.clone(),
                        route: request.route.clone(),
                    });
                }
            }
            None if self.is_admitted(&request.app) => {
                return Err(AppAdmissionError::DeclarationRequired(request.app.clone()));
            }
            None => return Err(AppAdmissionError::NotAllowed(request.app.clone())),
        }
        self.permits(&request.app, &request.route)
    }

    pub fn permits(
        &self,
        app: &AppId,
        route: &AppRouteId,
    ) -> Result<ResidentEndpointRoute, AppAdmissionError> {
        let routes = self.routes.get(app);
        let grant = self.grants.get(app);
        if routes.is_none() && grant.is_none() {
            return Err(AppAdmissionError::NotAllowed(app.clone()));
        }
        if self.denied.contains(&(app.clone(), route.clone())) {
            return Err(AppAdmissionError::RouteDenied {
                app: app.clone(),
                route: route.clone(),
            });
        }
        if grant.is_some_and(|grant| grant.agent)
            && self
                .agents_closed
                .iter()
                .any(|closed| closed.matches(route.as_str()))
        {
            return Err(AppAdmissionError::ClosedToAgents {
                app: app.clone(),
                route: route.clone(),
            });
        }
        let not_granted = || AppAdmissionError::RouteNotGranted {
            app: app.clone(),
            route: route.clone(),
        };
        if let Some(selected) = routes.and_then(|routes| routes.get(route)) {
            return Ok(selected.clone());
        }
        match grant {
            Some(grant) if grant.grants_route(route) => self
                .served
                .get(route)
                .or_else(|| self.defaults.get(route))
                .cloned()
                .ok_or_else(not_granted),
            Some(_) => Err(not_granted()),
            None => self.defaults.get(route).cloned().ok_or_else(not_granted),
        }
    }

    pub fn authority(&self, request: &AppRequest) -> Option<AppAuthority> {
        let declaration = request.declaration.clone()?;
        let grant = self.grants.get(&request.app)?.clone();
        Some(AppAuthority::new(declaration, grant))
    }

    pub fn grant_app(&mut self, grant: AppGrant) {
        self.grants.insert(grant.app.clone(), grant);
    }

    pub fn app_grant(&self, app: &AppId) -> Option<&AppGrant> {
        self.grants.get(app)
    }

    pub fn close_to_agents(&mut self, pattern: NamePattern) {
        if !self.agents_closed.contains(&pattern) {
            self.agents_closed.push(pattern);
        }
    }

    pub fn serve(&mut self, route: ResidentEndpointRoute) {
        self.served
            .insert(AppRouteId::new(route.id()).expect("valid route"), route);
    }

    pub fn grant_default(&mut self, route: ResidentEndpointRoute) {
        self.defaults
            .insert(AppRouteId::new(route.id()).expect("valid route"), route);
    }

    pub fn is_admitted(&self, app: &AppId) -> bool {
        self.routes.contains_key(app) || self.grants.contains_key(app)
    }

    pub fn set_denied(&mut self, app: AppId, route: AppRouteId, denied: bool) {
        if denied {
            self.denied.insert((app, route));
        } else {
            self.denied.remove(&(app, route));
        }
    }

    pub fn revoke(&mut self, app: &AppId, route: &AppRouteId) {
        if let Some(routes) = self.routes.get_mut(app) {
            routes.remove(route);
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&AppId, &AppRouteId)> {
        let declared = self.grants.iter().flat_map(move |(app, grant)| {
            self.served
                .keys()
                .chain(
                    self.defaults
                        .keys()
                        .filter(move |route| !self.served.contains_key(*route)),
                )
                .filter(move |route| grant.grants_route(route))
                .filter(move |route| {
                    !self.routes.get(app).is_some_and(|routes| {
                        routes.contains_key(*route) || self.defaults.contains_key(*route)
                    })
                })
                .filter(move |route| !self.denied.contains(&(app.clone(), (*route).clone())))
                .map(move |route| (app, route))
        });
        self.routes
            .iter()
            .flat_map(move |(app, routes)| {
                routes
                    .keys()
                    .chain(
                        self.defaults
                            .keys()
                            .filter(move |route| !routes.contains_key(*route)),
                    )
                    .filter(move |route| !self.denied.contains(&(app.clone(), (*route).clone())))
                    .map(move |route| (app, route))
            })
            .chain(declared)
    }
}

#[derive(Clone, Debug, Default)]
pub struct AppRouteGrants {
    routes: Arc<RwLock<AllowedAppRoutes>>,
    #[cfg(feature = "door-serve")]
    sessions: Arc<std::sync::Mutex<Vec<lifetime::Session>>>,
}

impl AppRouteGrants {
    pub fn new(routes: AllowedAppRoutes) -> Self {
        Self {
            routes: Arc::new(RwLock::new(routes)),
            #[cfg(feature = "door-serve")]
            sessions: Arc::default(),
        }
    }

    pub fn grant(&self, app: AppId, route: ResidentEndpointRoute) {
        self.update(|routes| routes.grant(app, route));
    }

    pub fn current(&self) -> AllowedAppRoutes {
        self.routes
            .read()
            .expect("app grants are never poisoned")
            .clone()
    }

    pub fn update(&self, change: impl FnOnce(&mut AllowedAppRoutes)) {
        self.change(change);
    }

    pub(super) fn change<T>(&self, change: impl FnOnce(&mut AllowedAppRoutes) -> T) -> T {
        let mut routes = self.routes.write().expect("app grants are never poisoned");
        let result = change(&mut routes);
        #[cfg(feature = "door-serve")]
        self.sessions.lock().expect("launch sessions").retain(|s| s.current(&routes));
        result
    }

    pub fn grant_default(&self, route: ResidentEndpointRoute) {
        self.update(|routes| routes.grant_default(route));
    }
}

#[cfg(test)]
mod tests;
