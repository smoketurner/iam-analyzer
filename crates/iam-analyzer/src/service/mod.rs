//! AWS service definitions for policy validation.
//!
//! This module provides access to AWS service definitions from the
//! Service Authorization Reference, enabling validation of:
//! - Action names
//! - Condition keys
//! - Resource ARN formats
//!
//! Service definitions are cached locally and fetched on-demand.

mod cache;
mod fetcher;
pub mod types;

pub use cache::ServiceCache;
pub use fetcher::ServiceFetcher;
pub use types::{ActionDefinition, ServiceDefinition, ServiceRegistry};

use crate::error::Result;

/// Service loader that manages fetching and caching of service definitions.
///
/// # Examples
///
/// ```
/// use iam_analyzer::ServiceLoader;
///
/// // Create a loader in offline mode (no network requests)
/// let loader = ServiceLoader::new(true);
/// assert!(loader.is_offline());
/// ```
pub struct ServiceLoader {
    cache: Option<ServiceCache>,
    fetcher: Option<ServiceFetcher>,
    offline: bool,
}

impl ServiceLoader {
    /// Create a new service loader.
    ///
    /// # Arguments
    /// * `offline` - If true, only use cached data (no network requests)
    pub fn new(offline: bool) -> Self {
        let cache = ServiceCache::new();
        let fetcher = if offline {
            None
        } else {
            ServiceFetcher::new().ok()
        };

        Self {
            cache,
            fetcher,
            offline,
        }
    }

    /// An offline loader of the definitions in `directory`, which does not depend on
    /// what the user has cached.
    #[cfg(test)]
    pub(crate) fn from_directory(directory: &str) -> Self {
        Self {
            cache: Some(ServiceCache::at(directory)),
            fetcher: None,
            offline: true,
        }
    }

    /// Check if the loader is in offline mode.
    pub fn is_offline(&self) -> bool {
        self.offline
    }

    /// Check if service definitions are available (cached or fetchable).
    pub fn is_available(&self) -> bool {
        self.cache.is_some() || self.fetcher.is_some()
    }

    /// Load a service definition by name.
    ///
    /// Returns None if:
    /// - In offline mode and service is not cached
    /// - Service cannot be fetched (network error, unknown service)
    pub fn load(&self, service_name: &str) -> Result<Option<ServiceDefinition>> {
        // Try to load from cache first
        if let Some(cache) = &self.cache
            && let Some(service) = cache.load(service_name)?
        {
            return Ok(Some(service));
        }

        // If offline, we can't fetch
        if self.offline {
            return Ok(None);
        }

        // Try to fetch from API
        if let Some(fetcher) = &self.fetcher {
            match fetcher.fetch_service(service_name) {
                Ok(service) => {
                    // Cache the fetched service
                    if let Some(cache) = &self.cache {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "the service was fetched; failing to cache it only costs a refetch"
                        )]
                        let _ = cache.save(&service);
                    }
                    return Ok(Some(service));
                }
                Err(_) => {
                    // Service not found or fetch error
                    return Ok(None);
                }
            }
        }

        Ok(None)
    }

    /// Force refresh of a service definition from the API.
    ///
    /// Returns None if in offline mode or fetch fails.
    pub fn refresh(&self, service_name: &str) -> Result<Option<ServiceDefinition>> {
        if self.offline {
            return Ok(None);
        }

        if let Some(fetcher) = &self.fetcher {
            match fetcher.fetch_service(service_name) {
                Ok(service) => {
                    if let Some(cache) = &self.cache {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "the service was fetched; failing to cache it only costs a refetch"
                        )]
                        let _ = cache.save(&service);
                    }
                    return Ok(Some(service));
                }
                Err(_) => return Ok(None),
            }
        }

        Ok(None)
    }

    /// Check if a service is cached.
    pub fn is_cached(&self, service_name: &str) -> bool {
        self.cache.as_ref().is_some_and(|c| c.has(service_name))
    }

    /// List all cached services.
    pub fn list_cached(&self) -> Result<Vec<String>> {
        if let Some(cache) = &self.cache {
            cache.list_cached()
        } else {
            Ok(Vec::new())
        }
    }

    /// Refresh all cached services from the API.
    pub fn refresh_all(&self) -> Result<usize> {
        if self.offline {
            return Ok(0);
        }

        let cached = self.list_cached()?;
        let mut refreshed = 0_usize;

        for service_name in cached {
            if self.refresh(&service_name)?.is_some() {
                refreshed = refreshed.saturating_add(1);
            }
        }

        Ok(refreshed)
    }
}

impl Default for ServiceLoader {
    fn default() -> Self {
        Self::new(false)
    }
}

/// An action string such as `s3:GetObject`, as written in a policy or request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionName<'a>(&'a str);

impl<'a> ActionName<'a> {
    /// Wrap an action string.
    pub fn new(action: &'a str) -> Self {
        Self(action)
    }

    /// The service prefix (e.g., "s3:GetObject" -> "s3").
    pub fn service(&self) -> Option<&'a str> {
        self.0.split(':').next()
    }

    /// The action name (e.g., "s3:GetObject" -> "GetObject").
    pub fn name(&self) -> Option<&'a str> {
        self.0.split(':').nth(1)
    }

    /// True if the action string contains wildcards.
    pub fn has_wildcard(&self) -> bool {
        self.0.contains('*') || self.0.contains('?')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_service_name() {
        assert_eq!(ActionName::new("s3:GetObject").service(), Some("s3"));
        assert_eq!(ActionName::new("iam:CreateUser").service(), Some("iam"));
        assert_eq!(ActionName::new("ec2:*").service(), Some("ec2"));
        assert_eq!(ActionName::new("invalid").service(), Some("invalid"));
    }

    #[test]
    fn test_extract_action_name() {
        assert_eq!(ActionName::new("s3:GetObject").name(), Some("GetObject"));
        assert_eq!(ActionName::new("iam:CreateUser").name(), Some("CreateUser"));
        assert_eq!(ActionName::new("ec2:*").name(), Some("*"));
        assert_eq!(ActionName::new("invalid").name(), None);
    }

    #[test]
    fn test_has_wildcard() {
        assert!(ActionName::new("s3:*").has_wildcard());
        assert!(ActionName::new("s3:Get*").has_wildcard());
        assert!(ActionName::new("s3:Get?bject").has_wildcard());
        assert!(!ActionName::new("s3:GetObject").has_wildcard());
    }

    #[test]
    fn test_offline_loader() {
        let loader = ServiceLoader::new(true);
        assert!(loader.is_offline());
        // Should return None for uncached service
        assert!(loader.load("nonexistent").unwrap().is_none());
    }
}
