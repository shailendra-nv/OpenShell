// SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Typed calls for the published MXC `IsolationSession` lifecycle.
//!
//! The published provision operation uses unrestricted networking. These
//! operations qualify the lifecycle. `OpenShell` policy admission is separate.

use super::{MXC_SCHEMA_VERSION, MxcProcess};
use base64::Engine as _;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output, Stdio};
use std::time::Duration;
use thiserror::Error;
use tokio::process::{Child, Command};

const OPERATION_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IsolationSessionFailureCode {
    BackendUnavailable,
    BackendError,
    PolicyValidation,
    MalformedRequest,
    MalformedId,
    StaleId,
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Error)]
pub enum IsolationSessionError {
    #[error("could not run wxc-exec {operation}: {source}")]
    Command {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("wxc-exec {0} timed out")]
    Timeout(&'static str),
    #[error("wxc-exec {operation} failed with {status}, MXC error {code:?}")]
    Rejected {
        operation: &'static str,
        status: ExitStatus,
        code: Option<IsolationSessionFailureCode>,
        native_code: Option<u32>,
    },
    #[error("invalid wxc-exec {operation} response: {source}")]
    Response {
        operation: &'static str,
        #[source]
        source: serde_json::Error,
    },
    #[error("wxc-exec provision returned an empty sandbox ID")]
    MissingSandboxId,
}

/// A provisioned session. MXC owns the encoding of the session ID.
pub struct ProvisionedIsolationSession {
    sandbox_id: String,
    ephemeral_workspace_path: Option<PathBuf>,
}

impl ProvisionedIsolationSession {
    #[must_use]
    pub fn workspace(&self) -> Option<&Path> {
        self.ephemeral_workspace_path
            .as_deref()
            .filter(|workspace| workspace.is_absolute())
    }
}

/// Invokes state-aware operations using MXC's published v1.0.0 wire format.
pub struct IsolationSessionExecutor {
    executable: PathBuf,
}

impl IsolationSessionExecutor {
    #[must_use]
    pub fn new(executable: PathBuf) -> Self {
        Self { executable }
    }

    /// Report availability in the Windows session of the calling process.
    pub async fn is_available(&self) -> Result<bool, IsolationSessionError> {
        #[derive(Deserialize)]
        struct Probe {
            probes: Capabilities,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Capabilities {
            #[serde(default)]
            isolation_session_available: bool,
        }

        let mut command = self.command();
        command.arg("--probe");
        let output = complete(command, "probe").await?;
        Ok(decode::<Probe>(&output, "probe")?
            .probes
            .isolation_session_available)
    }

    pub async fn provision(&self) -> Result<ProvisionedIsolationSession, IsolationSessionError> {
        #[derive(Deserialize)]
        struct ProvisionResponse {
            result: ProvisionResult,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ProvisionResult {
            sandbox_id: String,
            metadata: Option<ProvisionMetadata>,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ProvisionMetadata {
            ephemeral_workspace_path: Option<PathBuf>,
        }

        let config = json!({
            "version": MXC_SCHEMA_VERSION,
            "containment": "isolation_session",
            "network": {
                "egress": { "default": "allow" },
                "ingress": { "default": "allow", "hostLoopback": "allow" },
            },
        });
        let output = complete(self.operation("provision", None, &config), "provision").await?;
        let session = decode::<ProvisionResponse>(&output, "provision")?.result;
        if session.sandbox_id.is_empty() {
            return Err(IsolationSessionError::MissingSandboxId);
        }
        Ok(ProvisionedIsolationSession {
            sandbox_id: session.sandbox_id,
            ephemeral_workspace_path: session
                .metadata
                .and_then(|metadata| metadata.ephemeral_workspace_path),
        })
    }

    pub async fn start(
        &self,
        session: &ProvisionedIsolationSession,
    ) -> Result<(), IsolationSessionError> {
        self.transition("start", session).await
    }

    /// Spawn a command with piped I/O. The caller owns the exit status and
    /// streams, which carry workload output.
    pub fn spawn_exec(
        &self,
        session: &ProvisionedIsolationSession,
        process: &MxcProcess,
    ) -> Result<Child, IsolationSessionError> {
        let config = json!({
            "version": MXC_SCHEMA_VERSION,
            "process": {
                "commandLine": process.command_line,
                "cwd": process.cwd,
                "env": process.env,
                "inheritDefaultEnv": true,
                "timeout": process.timeout,
            },
        });
        self.operation("exec", Some(session), &config)
            .spawn()
            .map_err(|source| IsolationSessionError::Command {
                operation: "exec",
                source,
            })
    }

    pub async fn stop(
        &self,
        session: &ProvisionedIsolationSession,
    ) -> Result<(), IsolationSessionError> {
        self.transition("stop", session).await
    }

    pub async fn deprovision(
        &self,
        session: &ProvisionedIsolationSession,
    ) -> Result<(), IsolationSessionError> {
        self.transition("deprovision", session).await
    }

    async fn transition(
        &self,
        operation: &'static str,
        session: &ProvisionedIsolationSession,
    ) -> Result<(), IsolationSessionError> {
        let config = json!({ "version": MXC_SCHEMA_VERSION });
        complete(self.operation(operation, Some(session), &config), operation).await?;
        Ok(())
    }

    fn command(&self) -> Command {
        let mut command = Command::new(&self.executable);
        command
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn operation(
        &self,
        operation: &'static str,
        session: Option<&ProvisionedIsolationSession>,
        config: &Value,
    ) -> Command {
        let mut command = self.command();
        command
            .arg("--operation")
            .arg(operation)
            .arg("--config-base64")
            .arg(base64::engine::general_purpose::STANDARD.encode(config.to_string()));
        if let Some(session) = session {
            command.arg("--container-id").arg(&session.sandbox_id);
        }
        command
    }
}

async fn complete(
    mut command: Command,
    operation: &'static str,
) -> Result<Output, IsolationSessionError> {
    let output = tokio::time::timeout(OPERATION_TIMEOUT, command.output())
        .await
        .map_err(|_| IsolationSessionError::Timeout(operation))?
        .map_err(|source| IsolationSessionError::Command { operation, source })?;
    if output.status.success() {
        Ok(output)
    } else {
        let reported = read_failure(&output);
        Err(IsolationSessionError::Rejected {
            operation,
            status: output.status,
            code: reported.as_ref().map(|failure| failure.code),
            native_code: reported
                .and_then(|failure| failure.native_code)
                .as_deref()
                .and_then(|hex| hex.strip_prefix("0x"))
                .and_then(|digits| u32::from_str_radix(digits, 16).ok()),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecutorFailure {
    code: IsolationSessionFailureCode,
    native_code: Option<String>,
}

fn read_failure(output: &Output) -> Option<ExecutorFailure> {
    #[derive(Deserialize)]
    struct FailureEnvelope {
        error: ExecutorFailure,
    }

    // Some executor operations report errors on stdout. Read only the
    // structured code fields. The message can include request data.
    [&output.stderr, &output.stdout]
        .into_iter()
        .find_map(|stream| serde_json::from_slice::<FailureEnvelope>(stream).ok())
        .map(|envelope| envelope.error)
}

fn decode<T: serde::de::DeserializeOwned>(
    output: &Output,
    operation: &'static str,
) -> Result<T, IsolationSessionError> {
    serde_json::from_slice(&output.stdout)
        .map_err(|source| IsolationSessionError::Response { operation, source })
}
