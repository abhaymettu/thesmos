#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// O94 / H2 6-Rank Source-Authority Lattice (lower numeric rank = higher authority).
/// Strictly dominates timestamps so casual recent notes can never overwrite verified receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SourceAuthorityRank {
    VerifiedLiveReceipt = 1,
    CanonicalHotCore = 2,
    ArchitectureSpec = 3,
    ResearchNote = 4,
    DailyLogOrChat = 5,
    UnverifiedDraft = 6,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityRecord {
    pub entity_key: String,
    pub rank: SourceAuthorityRank,
    pub timestamp_unix: u64,
    pub content_hash_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityResolution {
    Accepted(AuthorityRecord),
    ConflictProposal {
        winner: AuthorityRecord,
        challenger: AuthorityRecord,
    },
}

/// Arbitrates an incoming update against an existing record strictly by authority rank first.
pub fn resolve_authority_update(
    existing: &AuthorityRecord,
    incoming: &AuthorityRecord,
) -> AuthorityResolution {
    if incoming.rank < existing.rank
        || (incoming.rank == existing.rank && incoming.timestamp_unix >= existing.timestamp_unix)
    {
        AuthorityResolution::Accepted(incoming.clone())
    } else {
        AuthorityResolution::ConflictProposal {
            winner: existing.clone(),
            challenger: incoming.clone(),
        }
    }
}
