#[cfg(feature = "door-serve")]
use std::future::Future;

use ostiary::local_endpoint::LocalStream;

#[cfg(all(feature = "door-serve", windows))]
mod windows;
#[cfg(all(feature = "door-serve", windows))]
use windows::{create_pipe_instance, serve_platform};

#[cfg(all(feature = "door-serve", unix))]
mod unix;
#[cfg(all(feature = "door-serve", unix))]
pub use unix::prepare_unix_endpoint;
#[cfg(all(feature = "door-serve", unix))]
use unix::serve_platform;

#[cfg(feature = "door-serve")]
pub struct LocalListener {
    #[cfg(windows)]
    endpoint: String,
    #[cfg(windows)]
    what: &'static str,
    #[cfg(windows)]
    user: String,
    #[cfg(windows)]
    listener: tokio::net::windows::named_pipe::NamedPipeServer,
    #[cfg(not(windows))]
    listener: tokio::net::UnixListener,
}

#[cfg(feature = "door-serve")]
impl LocalListener {
    pub async fn bind(endpoint: &str, what: &'static str) -> Result<Self, std::io::Error> {
        #[cfg(windows)]
        let user = peer_facts::current_user_sid()?;
        #[cfg(windows)]
        let listener = create_pipe_instance(endpoint, &user, true)?;

        #[cfg(not(windows))]
        let listener = {
            use std::os::unix::fs::PermissionsExt;

            prepare_unix_endpoint(std::path::Path::new(endpoint)).await?;
            let listener = tokio::net::UnixListener::bind(endpoint)?;
            std::fs::set_permissions(endpoint, std::fs::Permissions::from_mode(0o600))?;
            listener
        };

        tracing::info!(endpoint, door = what, "resident endpoint listening");

        Ok(Self {
            #[cfg(windows)]
            endpoint: endpoint.to_owned(),
            #[cfg(windows)]
            what,
            #[cfg(windows)]
            user,
            listener,
        })
    }

    pub async fn serve<H, F>(self, handle: H) -> Result<(), std::io::Error>
    where
        H: Fn(Box<dyn LocalStream>) -> F + Clone + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        self.serve_with_peer(move |stream, _peer| handle(stream))
            .await
    }

    pub async fn serve_with_peer<H, F>(self, handle: H) -> Result<(), std::io::Error>
    where
        H: Fn(Box<dyn LocalStream>, Option<peer_facts::Connected>) -> F + Clone + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        serve_platform(self, handle).await
    }
}

#[cfg(feature = "door-serve")]
pub async fn serve_local<H, F>(
    endpoint: &str,
    what: &'static str,
    handle: H,
) -> Result<(), std::io::Error>
where
    H: Fn(Box<dyn LocalStream>) -> F + Clone + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    LocalListener::bind(endpoint, what)
        .await?
        .serve(handle)
        .await
}
