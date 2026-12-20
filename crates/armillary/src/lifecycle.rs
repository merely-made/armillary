#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShutdownFailure {
    pub resource: &'static str,
    pub error: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShutdownReport {
    failures: Vec<ShutdownFailure>,
}

impl ShutdownReport {
    pub fn is_clean(&self) -> bool {
        self.failures.is_empty()
    }

    pub fn failure(&self, resource: &str) -> Option<&str> {
        self.failures
            .iter()
            .find(|failure| failure.resource == resource)
            .map(|failure| failure.error.as_str())
    }

    pub fn into_failures(self) -> Vec<ShutdownFailure> {
        self.failures
    }
}

pub type CloseFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + 'a>>;

pub type CloseAction<'a> = Box<dyn FnOnce() -> CloseFuture<'a> + 'a>;

pub async fn close_all<'a>(
    actions: impl IntoIterator<Item = (&'static str, CloseAction<'a>)>,
) -> ShutdownReport {
    let mut report = ShutdownReport::default();
    for (resource, close) in actions {
        if let Err(error) = close().await {
            report.failures.push(ShutdownFailure { resource, error });
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::ShutdownReport;

    #[test]
    fn empty_report_is_clean() {
        assert!(ShutdownReport::default().is_clean());
    }
}
