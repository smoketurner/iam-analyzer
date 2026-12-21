//! File-based configuration: policy files, the organization config and the
//! context files.
//!
//! These are the formats the `iam-analyzer` CLI reads. They live in the
//! library so other tools can load the same files.

pub mod context_files;
pub mod organization;
pub mod policy_loader;

pub use context_files::{
    ContextFile, NetworkContext, PrincipalContextFile, RequestContext, RequestContextFile,
    ResourceContextFile, SessionContext,
};
pub use organization::{HierarchyConfig, OrganizationConfig, OuConfig};
pub use policy_loader::{HierarchyKind, LoadEvent, PolicyLoader};
