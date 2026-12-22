//! File-based configuration: policy files, the organization config and the
//! context files.
//!
//! These are the formats the `iam-analyzer` CLI reads. They live in the
//! library so other tools can load the same files.

mod context_files;
mod organization;
mod policy_loader;

pub use context_files::{
    ContextFile, PrincipalContextFile, RequestContextFile, ResourceContextFile,
};
pub use organization::OrganizationConfig;
pub use policy_loader::{HierarchyKind, LoadEvent, PolicyLoader};
