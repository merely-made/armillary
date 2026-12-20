use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResidentEndpointRoute {
    id: String,
    notice_poll_interval: Duration,
}

impl ResidentEndpointRoute {
    pub fn new(
        id: impl Into<String>,
        notice_poll_interval: Duration,
    ) -> Result<Self, ResidentEndpointRouteError> {
        let id = id.into();
        if id.is_empty() || id.chars().any(char::is_whitespace) {
            return Err(ResidentEndpointRouteError::InvalidId { id });
        }
        if notice_poll_interval.is_zero() {
            return Err(ResidentEndpointRouteError::ZeroNoticePollInterval);
        }
        Ok(Self {
            id,
            notice_poll_interval,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn notice_poll_interval(&self) -> Duration {
        self.notice_poll_interval
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResidentEndpointRouteError {
    #[error("resident endpoint route id is empty or contains whitespace: {id:?}")]
    InvalidId { id: String },
    #[error("resident endpoint route notice poll interval must be non-zero")]
    ZeroNoticePollInterval,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_needs_an_id_without_whitespace_and_a_poll_interval() {
        assert!(matches!(
            ResidentEndpointRoute::new("not a route", Duration::from_millis(1)),
            Err(ResidentEndpointRouteError::InvalidId { .. })
        ));
        assert!(matches!(
            ResidentEndpointRoute::new("fixture", Duration::ZERO),
            Err(ResidentEndpointRouteError::ZeroNoticePollInterval)
        ));
        let route = ResidentEndpointRoute::new("fixture", Duration::from_millis(25)).unwrap();
        assert_eq!(route.id(), "fixture");
        assert_eq!(route.notice_poll_interval(), Duration::from_millis(25));
    }
}
