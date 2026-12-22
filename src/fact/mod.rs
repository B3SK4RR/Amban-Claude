//! Facts: the typed, deduplicated statements every lane emits and consumes.
pub mod identity;
pub mod index;
pub mod merge;
pub mod migrate;
pub mod model;
pub mod sanitize;
pub mod store;
pub mod validate;
pub mod views;

pub use index::FactIndex;
pub use model::{Confidence, Fact, FactError, FactKind, FactRecord, Provenance, ScopeStatus, Subject};
pub use store::{Novelty, StoreError, StoreHandle, StoredFact, UpsertResult};
