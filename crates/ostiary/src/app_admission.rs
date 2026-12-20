use serde::{Deserialize, Serialize};

use crate::declaration::{AppDeclaration, DeclarationError};

pub const APP_ENDPOINT_ENV: &str = "GRAPHSHELL_APP_ENDPOINT";

pub const APP_HELLO_SCHEMA: &str = "mere.graphshell/app-broker-hello/v1";

pub const APP_ROUTE_HELLO_SCHEMA: &str = "mere.graphshell/app-broker-hello/v2";

pub const APP_IDENTITY_ROUTE: &str = "identity";

#[cfg(all(windows, feature = "native"))]
const DEFAULT_WINDOWS_APP_ENDPOINT: &str = r"\\.\pipe\graphshell-device-app";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppId(String);

impl AppId {
    pub fn new(id: impl AsRef<str>) -> Self {
        Self(id.as_ref().trim().to_ascii_lowercase())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppRouteId(String);

impl AppRouteId {
    pub fn new(id: impl Into<String>) -> Result<Self, AppAdmissionError> {
        let id = id.into();
        if id.is_empty() || id.chars().any(char::is_whitespace) {
            return Err(AppAdmissionError::InvalidRoute(id));
        }
        Ok(Self(id))
    }

    pub fn identity() -> Self {
        Self(APP_IDENTITY_ROUTE.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for AppRouteId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for AppId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppAdmissionError {
    WrongSchema(String),
    NotAllowed(AppId),
    RouteNotGranted { app: AppId, route: AppRouteId },
    RouteDenied { app: AppId, route: AppRouteId },
    Unnamed,
    InvalidRoute(String),
    RouteOnLegacyHello,
    DeclarationOnLegacyHello,
    InvalidDeclaration(DeclarationError),
    DeclarationRequired(AppId),
    RouteUndeclared { app: AppId, route: AppRouteId },
    IdentityMismatch { app: AppId, expected: String },
    InvalidLaunch,
    AwaitingConsent(AppId),
    ClosedToAgents { app: AppId, route: AppRouteId },
}

impl std::fmt::Display for AppAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongSchema(found) => write!(
                f,
                "expected the first-party hello {APP_HELLO_SCHEMA} or \
                 {APP_ROUTE_HELLO_SCHEMA}, got {found}; \
                 a browser belongs on the browser endpoint"
            ),
            Self::NotAllowed(app) => {
                write!(f, "{app} is not an application this device admits")
            }
            Self::RouteNotGranted { app, route } => {
                write!(f, "{app} is not granted the resident route {route}")
            }
            Self::RouteDenied { app, route } => {
                write!(f, "{app} is explicitly denied the resident route {route}")
            }
            Self::Unnamed => f.write_str("the first-party hello named no application"),
            Self::InvalidRoute(route) => write!(
                f,
                "the first-party hello named an invalid resident route {route:?}"
            ),
            Self::RouteOnLegacyHello => {
                f.write_str("the version-one first-party hello cannot select a resident route")
            }
            Self::DeclarationOnLegacyHello => {
                f.write_str("the version-one first-party hello cannot carry a declaration")
            }
            Self::InvalidDeclaration(error) => write!(f, "the hello's declaration is invalid: {error}"),
            Self::DeclarationRequired(app) => {
                write!(f, "{app} is admitted by its declaration, and its hello declared nothing")
            }
            Self::RouteUndeclared { app, route } => {
                write!(f, "{app} did not declare the resident route {route}")
            }
            Self::IdentityMismatch { app, expected } => {
                write!(f, "the peer is not {app}: the owner pinned it to {expected}")
            }
            Self::InvalidLaunch => f.write_str("the hello's launch handle is malformed"),
            Self::AwaitingConsent(app) => {
                write!(f, "nobody has granted {app}; its declaration is put to the owner")
            }
            Self::ClosedToAgents { app, route } => {
                write!(f, "{route} is closed to agents, and the owner marks {app} an agent")
            }
        }
    }
}

impl std::error::Error for AppAdmissionError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppHello {
    pub schema: String,
    pub app: AppId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<AppRouteId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declaration: Option<AppDeclaration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch: Option<String>,
}

impl AppHello {
    pub fn new(app: AppId) -> Self {
        Self {
            schema: APP_HELLO_SCHEMA.to_string(),
            app,
            route: None,
            declaration: None,
            launch: None,
        }
    }

    pub fn for_route(app: AppId, route: AppRouteId) -> Self {
        Self {
            schema: APP_ROUTE_HELLO_SCHEMA.to_string(),
            app,
            route: Some(route),
            declaration: None,
            launch: None,
        }
    }

    pub fn launched(mut self, handle: LaunchHandle) -> Self {
        self.launch = Some(handle.to_hex());
        self
    }

    pub fn declaring(mut self, declaration: AppDeclaration) -> Self {
        self.declaration = Some(declaration);
        self
    }

    pub fn accept(self) -> Result<AppRequest, AppAdmissionError> {
        let app = AppId::new(self.app.as_str());
        if app.as_str().is_empty() {
            return Err(AppAdmissionError::Unnamed);
        }
        let route = match self.schema.as_str() {
            APP_HELLO_SCHEMA => {
                if self.route.is_some() {
                    return Err(AppAdmissionError::RouteOnLegacyHello);
                }
                if self.declaration.is_some() || self.launch.is_some() {
                    return Err(AppAdmissionError::DeclarationOnLegacyHello);
                }
                AppRouteId::identity()
            }
            APP_ROUTE_HELLO_SCHEMA => self
                .route
                .ok_or_else(|| AppAdmissionError::InvalidRoute(String::new()))?,
            _ => return Err(AppAdmissionError::WrongSchema(self.schema)),
        };
        let route = AppRouteId::new(route.0)?;
        if let Some(declaration) = &self.declaration {
            declaration
                .validate()
                .map_err(AppAdmissionError::InvalidDeclaration)?;
        }
        let launch = self
            .launch
            .as_deref()
            .map(|hex| LaunchHandle::from_hex(hex).ok_or(AppAdmissionError::InvalidLaunch))
            .transpose()?;
        Ok(AppRequest {
            app,
            route,
            declaration: self.declaration,
            launch,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRequest {
    pub app: AppId,
    pub route: AppRouteId,
    pub declaration: Option<AppDeclaration>,
    pub launch: Option<LaunchHandle>,
}

impl AppRequest {
    pub fn new(app: AppId, route: AppRouteId) -> Self {
        Self {
            app,
            route,
            declaration: None,
            launch: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LaunchHandle([u8; 32]);

impl LaunchHandle {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub fn from_hex(hex: &str) -> Option<Self> {
        if hex.len() != 64 || !hex.is_ascii() {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
        }
        Some(Self(bytes))
    }
}

impl std::fmt::Debug for LaunchHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LaunchHandle(..)")
    }
}


#[cfg(all(
    feature = "native",
    any(unix, windows),
    not(target_arch = "wasm32")
))]
pub fn configured_app_endpoint() -> String {
    std::env::var(APP_ENDPOINT_ENV)
        .ok()
        .filter(|endpoint| !endpoint.trim().is_empty())
        .unwrap_or_else(default_app_endpoint)
}

#[cfg(all(
    feature = "native",
    any(unix, windows),
    not(target_arch = "wasm32")
))]
pub fn default_app_endpoint() -> String {
    #[cfg(windows)]
    {
        DEFAULT_WINDOWS_APP_ENDPOINT.to_string()
    }
    #[cfg(not(windows))]
    {
        unix_app_endpoint(
            std::env::var_os("XDG_RUNTIME_DIR"),
            std::env::var_os("XDG_DATA_HOME"),
            std::env::var_os("HOME"),
        )
        .display()
        .to_string()
    }
}

#[cfg(any(all(unix, feature = "native", not(target_arch = "wasm32")), test))]
fn unix_app_endpoint(
    runtime: Option<std::ffi::OsString>,
    data_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> std::path::PathBuf {
    use std::path::PathBuf;
    runtime
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            data_home
                .map(PathBuf::from)
                .or_else(|| home.map(|home| PathBuf::from(home).join(".local/share")))
                .unwrap_or_else(|| PathBuf::from("."))
                .join("personae")
                .join("vault")
        })
        .join("graphshell-app.sock")
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_refusal_crosses_the_wire_typed() {
        for refusal in [
            AppAdmissionError::AwaitingConsent(AppId::new("app")),
            AppAdmissionError::ClosedToAgents {
                app: AppId::new("mcp.agent"),
                route: AppRouteId::new("retinue/radios").unwrap(),
            },
            AppAdmissionError::RouteUndeclared {
                app: AppId::new("app"),
                route: AppRouteId::new("custody").unwrap(),
            },
        ] {
            let message = crate::wire::AppHostMessage::<(), (), ()>::Refused { refusal: refusal.clone() };
            let text = serde_json::to_string(&message).unwrap();
            let back: crate::wire::AppHostMessage<(), (), ()> = serde_json::from_str(&text).unwrap();
            assert_eq!(back, message, "{text}");
            let mut wire = Vec::new();
            crate::frame::write_cbor_message(&mut wire, &message).unwrap();
            assert_eq!(crate::frame::read_cbor_message(&mut wire.as_slice()).unwrap(), Some(message));
        }
    }

    use super::*;
    use crate::declaration::AppGrant;

    #[test]
    fn the_browser_hello_is_refused_by_schema() {
        let wrong = AppHello {
            schema: "mere.graphshell/device-broker-hello/v1".to_string(),
            app: AppId::new("turnstone"),
            route: None,
            declaration: None,
            launch: None,
        };
        let error = wrong.accept().unwrap_err();
        assert!(matches!(error, AppAdmissionError::WrongSchema(_)));
        assert!(
            error.to_string().contains("browser endpoint"),
            "the refusal points at the right endpoint, got: {error}",
        );
    }

    #[test]
    fn a_hello_naming_nothing_is_refused() {
        let unnamed = AppHello::new(AppId::new("   "));
        assert_eq!(unnamed.accept().unwrap_err(), AppAdmissionError::Unnamed);
    }

    #[test]
    fn a_well_formed_hello_yields_its_application() {
        let hello = AppHello::new(AppId::new("turnstone"));
        assert_eq!(
            hello.clone().accept().unwrap(),
            AppRequest::new(AppId::new("turnstone"), AppRouteId::identity())
        );
        let json = serde_json::to_string(&hello).unwrap();
        assert!(
            !json.contains("route"),
            "the legacy hello stays byte-shaped"
        );
        assert_eq!(serde_json::from_str::<AppHello>(&json).unwrap(), hello);
    }

    #[test]
    fn a_legacy_hello_cannot_smuggle_a_route() {
        let hello = AppHello {
            schema: APP_HELLO_SCHEMA.to_string(),
            app: AppId::new("turnstone"),
            route: Some(AppRouteId::new("knot").unwrap()),
            declaration: None,
            launch: None,
        };
        assert_eq!(
            hello.accept().unwrap_err(),
            AppAdmissionError::RouteOnLegacyHello
        );
    }

    #[cfg(all(
        feature = "native",
        any(unix, windows),
        not(target_arch = "wasm32")
    ))]
    #[test]
    fn the_default_endpoint_is_named() {
        assert!(!default_app_endpoint().is_empty());
    }

    fn knotlike() -> (AppDeclaration, AppGrant) {
        use crate::declaration::NamePattern;
        let declaration = AppDeclaration {
            routes: vec![NamePattern::exact("custody"), NamePattern::prefix("mere/")],
            ..AppDeclaration::default()
        };
        let mut grant = AppGrant::new(AppId::new("knotlike"));
        grant.routes = vec![NamePattern::exact("custody"), NamePattern::prefix("mere/")];
        (declaration, grant)
    }

    #[test]
    fn a_declaration_rides_only_the_route_hello() {
        let (declaration, _) = knotlike();
        let mut legacy = AppHello::new(AppId::new("knotlike"));
        legacy.declaration = Some(declaration.clone());
        assert_eq!(legacy.accept().unwrap_err(), AppAdmissionError::DeclarationOnLegacyHello);
        let hello = AppHello::for_route(AppId::new("knotlike"), AppRouteId::new("custody").unwrap())
            .declaring(declaration);
        let json = serde_json::to_string(&hello).unwrap();
        assert_eq!(serde_json::from_str::<AppHello>(&json).unwrap(), hello);
        let mut wire = Vec::new();
        crate::frame::write_cbor_message(&mut wire, &hello).unwrap();
        let read: Option<AppHello> = crate::frame::read_cbor_message(&mut wire.as_slice()).unwrap();
        assert_eq!(read, Some(hello), "the hello crosses as CBOR (D225)");
        let undeclared = AppHello::for_route(AppId::new("knotlike"), AppRouteId::new("custody").unwrap());
        assert!(!serde_json::to_string(&undeclared).unwrap().contains("declaration"));
    }

    #[test]
    fn a_windows_image_matches_without_case_or_separator_style() {
        let pin = crate::declaration::WindowsAppIdentity { image: r"C:\Program Files\Knot\knot.exe".into() };
        assert!(pin.matches(r"c:\program files\knot\KNOT.EXE"));
        assert!(pin.matches("C:/Program Files/Knot/knot.exe"));
        assert!(!pin.matches(r"C:\Program Files\Knot\knot-helper.exe"));
    }

    #[test]
    fn a_launch_handle_rides_only_the_route_hello_as_hex() {
        let handle = LaunchHandle::from_bytes([0xab; 32]);
        let hello = AppHello::for_route(AppId::new("knotlike"), AppRouteId::new("custody").unwrap()).launched(handle);
        assert_eq!(hello.clone().accept().unwrap().launch, Some(handle));
        assert!(!format!("{handle:?}").contains("ab"), "a handle never prints");
        let mut bad = hello.clone();
        bad.launch = Some("zz".into());
        assert_eq!(bad.accept().unwrap_err(), AppAdmissionError::InvalidLaunch);
        let mut legacy = AppHello::new(AppId::new("knotlike"));
        legacy.launch = Some(handle.to_hex());
        assert_eq!(legacy.accept().unwrap_err(), AppAdmissionError::DeclarationOnLegacyHello);
        assert_eq!(LaunchHandle::from_hex(&handle.to_hex()), Some(handle));
    }

    #[test]
    fn the_socket_path_is_pinned() {
        use std::path::Path;
        let path = |runtime: Option<&str>, data: Option<&str>, home: Option<&str>| {
            unix_app_endpoint(runtime.map(Into::into), data.map(Into::into), home.map(Into::into))
        };
        assert_eq!(path(Some("/run/user/501"), Some("/d"), Some("/h")), Path::new("/run/user/501/graphshell-app.sock"));
        assert_eq!(
            path(None, None, Some("/Users/k")),
            Path::new("/Users/k/.local/share/personae/vault/graphshell-app.sock"),
            "macOS sets no XDG directories"
        );
        assert_eq!(path(None, Some("/d"), Some("/h")), Path::new("/d/personae/vault/graphshell-app.sock"));
        assert_eq!(path(None, None, None), Path::new("./personae/vault/graphshell-app.sock"));
    }
}
