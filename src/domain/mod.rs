pub mod approach;
pub mod attack;
pub mod diamond;
pub mod engagement;
pub mod error;
pub mod kill_chain;
pub mod ledger;
pub mod methodology;
pub mod phase;
pub mod repos;

pub use error::{DomainError, DomainResult};
pub use phase::{canonical_phases, is_canonical_phase, validate_plan, EngagementPhase};
