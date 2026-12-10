#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thesmos_contracts::{DecisionReceiptV1, PolicyDescribeV1};
use thesmos_policy::{ActionRequest, PolicyIr};

use crate::capabilities::{OsCapabilityProfile, detect_os_capabilities};
use crate::error::MediatorError;

pub const MAX_IPC_FRAME_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum MediatorRpcRequest {
    Ping,
    EvaluatePolicy { request: Box<ActionRequest> },
    DescribePolicy,
    GetCapabilities,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediatorRpcResponse {
    Pong,
    Decision { receipt: DecisionReceiptV1 },
    PolicyDescription { description: PolicyDescribeV1 },
    Capabilities { profile: OsCapabilityProfile },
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
#[derive(Debug)]
pub struct SessionMediator {
    policy: PolicyIr,
}

impl SessionMediator {
    pub fn new(policy: PolicyIr) -> Self {
        Self { policy }
    }

    pub fn handle_request(&self, req: MediatorRpcRequest) -> MediatorRpcResponse {
        match req {
            MediatorRpcRequest::Ping => MediatorRpcResponse::Pong,
            MediatorRpcRequest::EvaluatePolicy { request } => {
                let receipt = self.policy.evaluate(&request);
                MediatorRpcResponse::Decision { receipt }
            }
            MediatorRpcRequest::DescribePolicy => MediatorRpcResponse::PolicyDescription {
                description: self.policy.describe(),
            },
            MediatorRpcRequest::GetCapabilities => MediatorRpcResponse::Capabilities {
                profile: detect_os_capabilities(),
            },
        }
    }

    /// Serves a single `AF_UNIX SOCK_STREAM` connection (portable across macOS and Linux).
    pub fn serve_one(&self, listener: &UnixListener) -> Result<(), MediatorError> {
        let (mut stream, _) = listener.accept()?;
        let req: MediatorRpcRequest = read_framed_json(&mut stream)?;
        let resp = self.handle_request(req);
        write_framed_json(&mut stream, &resp)?;
        Ok(())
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
