#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use thesmos_attest::AttestationLedger;
use thesmos_budget::BudgetPoolManager;
use thesmos_contracts::{
    DecisionReceiptV1, PolicyDescribeV1, SensitivityZone, StateRoot, TrustTier,
};
use thesmos_policy::{
    ActionRequest, AuthorityRecord, AuthorityResolution, GrantUsageStore, MediationEffect,
    MediationStage, PolicyIr, resolve_authority_update,
};
use thesmos_sandbox::{
    PeerCredentials, ProcessLifecycle, current_effective_uid, get_peer_credentials,
};

use crate::capabilities::{OsCapabilityProfile, detect_os_capabilities};
use crate::error::MediatorError;
use crate::exec::{
    MediatedExecResult, MediatedExecSpec, execute_single_shot_with_pinned_state,
};

pub const MAX_IPC_FRAME_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum MediatorRpcRequest {
    Ping,
    EvaluatePolicy {
        request: Box<ActionRequest>,
        #[serde(default)]
        stage: Option<MediationStage>,
        #[serde(default)]
        hook_effects: Vec<MediationEffect>,
    },
    DescribePolicy,
    GetCapabilities,
    ResolveAuthority {
        existing: AuthorityRecord,
        incoming: AuthorityRecord,
    },
    ExecuteCommand {
        principal: String,
        trust_tier: TrustTier,
        sensitivity: SensitivityZone,
        command: Vec<String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        budget_pool_id: Option<String>,
        #[serde(default)]
        est_microusd: u64,
        #[serde(default)]
        est_tokens: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediatorRpcResponse {
    Pong,
    Decision { receipt: DecisionReceiptV1 },
    PolicyDescription { description: PolicyDescribeV1 },
    Capabilities { profile: OsCapabilityProfile },
    Authority { resolution: AuthorityResolution },
    ExecResult { result: Box<MediatedExecResult> },
    Error { message: String },
}

/// Writes a 4-byte little-endian length-prefixed JSON frame over `AF_UNIX SOCK_STREAM`.
pub fn write_framed_json<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), MediatorError> {
    let payload = serde_json::to_vec(value)?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(MediatorError::FrameTooLarge {
            size: payload.len(),
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    let len_bytes = (payload.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads a bounded 4-byte little-endian length-prefixed JSON frame over `AF_UNIX SOCK_STREAM`.
pub fn read_framed_json<R: Read, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> Result<T, MediatorError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let size = u32::from_le_bytes(len_buf) as usize;
    if size > MAX_IPC_FRAME_BYTES {
        return Err(MediatorError::FrameTooLarge {
            size,
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    let mut payload = vec![0u8; size];
    reader.read_exact(&mut payload)?;
    let parsed = serde_json::from_slice(&payload)?;
    Ok(parsed)
}

/// 1:1 per-session `H1` `AF_UNIX SOCK_STREAM` mediator server.
/// Authenticates every peer via `SO_PEERCRED` (`getpeereid` on macOS) and holds a pinned
/// `StateRoot` FD across operations so parent-directory `renameat2(RENAME_EXCHANGE)` cannot
/// fork grants, budget pools, or attestation ledgers.
#[derive(Debug)]
pub struct SessionMediator {
    policy: PolicyIr,
    expected_uid: Option<u32>,
    extra_trusted_issuers: BTreeSet<String>,
    state_root: Option<StateRoot>,
    grant_store: Mutex<GrantUsageStore>,
    budget_manager: Option<Mutex<BudgetPoolManager>>,
    attestation_ledger: Option<Mutex<AttestationLedger>>,
}

impl SessionMediator {
    pub fn new(policy: PolicyIr) -> Self {
        Self {
            policy,
            expected_uid: Some(current_effective_uid()),
            extra_trusted_issuers: BTreeSet::new(),
            state_root: None,
            grant_store: Mutex::new(GrantUsageStore::in_memory()),
            budget_manager: None,
            attestation_ledger: None,
        }
    }

    pub fn expected_uid(&self) -> Option<u32> {
        self.expected_uid
    }

    pub fn state_root(&self) -> Option<&StateRoot> {
        self.state_root.as_ref()
    }

    pub fn with_expected_uid(mut self, uid: u32) -> Self {
        self.expected_uid = Some(uid);
        self
    }

    pub fn allow_any_uid(mut self) -> Self {
        self.expected_uid = None;
        self
    }

    pub fn with_trusted_issuers(mut self, issuers: BTreeSet<String>) -> Self {
        self.extra_trusted_issuers = issuers;
        self
    }

    pub fn with_grant_store(mut self, store: GrantUsageStore) -> Self {
        self.grant_store = Mutex::new(store);
        self
    }

    pub fn with_state_root(mut self, root: StateRoot) -> Self {
        self.state_root = Some(root);
        self
    }

    pub fn with_budget_manager(mut self, mgr: BudgetPoolManager) -> Self {
        self.budget_manager = Some(Mutex::new(mgr));
        self
    }

    pub fn with_attestation_ledger(mut self, ledger: AttestationLedger) -> Self {
        self.attestation_ledger = Some(Mutex::new(ledger));
        self
    }

    /// Pins `GrantUsageStore`, optional `BudgetPoolManager`, and optional `AttestationLedger`
    /// beneath one shared `StateRoot` directory FD for the lifetime of this mediator.
    pub fn with_pinned_state_root(
        mut self,
        root: StateRoot,
        grant_file: &str,
        budget_file: Option<&str>,
        ledger_file: Option<&str>,
    ) -> Result<Self, MediatorError> {
        let grant_store = GrantUsageStore::open_in_root(root.try_clone()?, grant_file)?;
        self.grant_store = Mutex::new(grant_store);
        if let Some(bf) = budget_file {
            let mgr = BudgetPoolManager::open_in_root(root.try_clone()?, bf)?;
            self.budget_manager = Some(Mutex::new(mgr));
        }
        if let Some(lf) = ledger_file {
            let ledger = AttestationLedger::open_in_root(root.try_clone()?, lf)?;
            self.attestation_ledger = Some(Mutex::new(ledger));
        }
        self.state_root = Some(root);
        Ok(self)
    }

    pub fn handle_request(&self, req: MediatorRpcRequest) -> MediatorRpcResponse {
        match req {
            MediatorRpcRequest::Ping => MediatorRpcResponse::Pong,
            MediatorRpcRequest::EvaluatePolicy {
                request,
                stage,
                hook_effects,
            } => {
                let extra = if self.extra_trusted_issuers.is_empty() {
                    None
                } else {
                    Some(&self.extra_trusted_issuers)
                };
                let mut guard = match self.grant_store.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return MediatorRpcResponse::Error {
                            message: "grant store lock poisoned (fail-closed)".to_string(),
                        };
                    }
                };
                let receipt = self.policy.evaluate_with_hooks_and_grants(
                    &request,
                    stage.unwrap_or(MediationStage::Send),
                    &hook_effects,
                    extra,
                    Some(&mut guard),
                );
                MediatorRpcResponse::Decision { receipt }
            }
            MediatorRpcRequest::DescribePolicy => MediatorRpcResponse::PolicyDescription {
                description: self.policy.describe(),
            },
            MediatorRpcRequest::GetCapabilities => MediatorRpcResponse::Capabilities {
                profile: detect_os_capabilities(),
            },
            MediatorRpcRequest::ResolveAuthority { existing, incoming } => {
                MediatorRpcResponse::Authority {
                    resolution: resolve_authority_update(&existing, &incoming),
                }
            }
            MediatorRpcRequest::ExecuteCommand {
                principal,
                trust_tier,
                sensitivity,
                command,
                timeout_ms,
                budget_pool_id,
                est_microusd,
                est_tokens,
            } => {
                let mut grant_guard = match self.grant_store.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return MediatorRpcResponse::Error {
                            message: "grant store lock poisoned (fail-closed)".to_string(),
                        };
                    }
                };
                let mut budget_guard = match self.budget_manager.as_ref() {
                    Some(m) => match m.lock() {
                        Ok(g) => Some(g),
                        Err(_) => {
                            return MediatorRpcResponse::Error {
                                message: "budget manager lock poisoned (fail-closed)".to_string(),
                            };
                        }
                    },
                    None => None,
                };
                let mut ledger_guard = match self.attestation_ledger.as_ref() {
                    Some(l) => match l.lock() {
                        Ok(g) => Some(g),
                        Err(_) => {
                            return MediatorRpcResponse::Error {
                                message: "attestation ledger lock poisoned (fail-closed)"
                                    .to_string(),
                            };
                        }
                    },
                    None => None,
                };
                let mut spec = MediatedExecSpec::new(principal, command);
                spec.trust_tier = trust_tier;
                spec.sensitivity = sensitivity;
                spec.trusted_grant_issuers = self.extra_trusted_issuers.clone();
                spec.budget_pool_id = budget_pool_id;
                spec.est_microusd = est_microusd;
                spec.est_tokens = est_tokens;
                if let Some(ms) = timeout_ms {
                    spec.lifecycle = ProcessLifecycle::Ephemeral {
                        timeout_ms: ms,
                        grace_ms: 250,
                        max_output_bytes: 1_048_576,
                    };
                }
                match execute_single_shot_with_pinned_state(
                    &self.policy,
                    &spec,
                    ledger_guard.as_deref_mut(),
                    Some(&mut grant_guard),
                    budget_guard.as_deref_mut(),
                ) {
                    Ok(res) => MediatorRpcResponse::ExecResult {
                        result: Box::new(res),
                    },
                    Err(e) => MediatorRpcResponse::Error {
                        message: e.to_string(),
                    },
                }
            }
        }
    }

    fn authenticate_peer(&self, stream: &UnixStream) -> Result<PeerCredentials, MediatorError> {
        let creds = get_peer_credentials(stream)?;
        if cfg!(target_os = "linux") && creds.pid <= 0 {
            return Err(MediatorError::UntrustedPeer {
                pid: creds.pid,
                uid: creds.uid,
            });
        }
        if let Some(expected_uid) = self.expected_uid
            && creds.uid != expected_uid
        {
            return Err(MediatorError::UntrustedPeer {
                pid: creds.pid,
                uid: creds.uid,
            });
        }
        Ok(creds)
    }

    /// Serves a single `AF_UNIX SOCK_STREAM` connection after authenticating `SO_PEERCRED`.
    pub fn serve_one(&self, listener: &UnixListener) -> Result<PeerCredentials, MediatorError> {
        let (mut stream, _) = listener.accept()?;
        let creds = self.authenticate_peer(&stream)?;
        let req: MediatorRpcRequest = read_framed_json(&mut stream)?;
        let resp = self.handle_request(req);
        write_framed_json(&mut stream, &resp)?;
        Ok(creds)
    }

    /// Serves up to `max_requests` sequential connections on the `AF_UNIX` listener.
    pub fn serve_n(
        &self,
        listener: &UnixListener,
        max_requests: usize,
    ) -> Result<usize, MediatorError> {
        let mut count = 0usize;
        while count < max_requests {
            self.serve_one(listener)?;
            count += 1;
        }
        Ok(count)
    }

    /// Serves multiple framed RPC calls on a single persistent warm `AF_UNIX` connection
    /// until the peer closes the stream (used for `<= 0.45 ms` warm H1 mediation).
    pub fn serve_connection_until_eof(
        &self,
        listener: &UnixListener,
    ) -> Result<(PeerCredentials, usize), MediatorError> {
        let (mut stream, _) = listener.accept()?;
        let creds = self.authenticate_peer(&stream)?;
        let mut served = 0usize;
        loop {
            let req: MediatorRpcRequest = match read_framed_json(&mut stream) {
                Ok(r) => r,
                Err(MediatorError::Io(e))
                    if e.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    break;
                }
                Err(e) => return Err(e),
            };
            let resp = self.handle_request(req);
            write_framed_json(&mut stream, &resp)?;
            served += 1;
        }
        Ok((creds, served))
    }
}

/// Client helper for calling a `SessionMediator` over `AF_UNIX SOCK_STREAM`.
pub fn call_mediator(
    socket_path: impl AsRef<Path>,
    req: &MediatorRpcRequest,
) -> Result<MediatorRpcResponse, MediatorError> {
    let mut stream = UnixStream::connect(socket_path)?;
    write_framed_json(&mut stream, req)?;
    read_framed_json(&mut stream)
}
