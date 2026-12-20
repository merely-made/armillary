use tokio::io::{AsyncRead, AsyncWrite};

pub trait LocalStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> LocalStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

#[cfg(windows)]
const PIPE_BUSY_PATIENCE: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(windows)]
const PIPE_BUSY_STEP: std::time::Duration = std::time::Duration::from_millis(20);

pub async fn connect_local(endpoint: &str) -> Result<Box<dyn LocalStream>, std::io::Error> {
    #[cfg(windows)]
    {
        const ERROR_PIPE_BUSY: i32 = 231;
        let deadline = tokio::time::Instant::now() + PIPE_BUSY_PATIENCE;
        loop {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(endpoint) {
                Ok(client) => return Ok(Box::new(client)),
                Err(error)
                    if error.raw_os_error() == Some(ERROR_PIPE_BUSY)
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(PIPE_BUSY_STEP).await;
                }
                Err(error) => return Err(error),
            }
        }
    }
    #[cfg(not(windows))]
    {
        Ok(Box::new(tokio::net::UnixStream::connect(endpoint).await?))
    }
}
