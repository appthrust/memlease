pub mod client;
pub mod election;
pub mod membership;
pub mod replication;
pub mod transport;

pub mod rpc {
    tonic::include_proto!("memlease.v1");
}

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientId {
    pub namespace: String,
    pub slot: String,
    pub address: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElectionConfig {
    pub api: String,
    pub namespace: String,
    pub name: String,
    pub uid: String,
    pub ca: PathBuf,
    pub token: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    Standby,
    // A successful acquisition clears the marker; retain the exact predecessor here.
    Acquired { previous: String, marker: String },
    Quarantine,
    Leader,
    Fenced,
}

#[derive(Clone, Debug)]
pub struct View {
    pub role: Role,
    pub holder: String,
    pub observed: String,
    pub mirror: String,
    pub serial: u64,
    pub hot: bool,
}

/// One process incarnation, at most one term. All methods are synchronous;
/// view() must enforce the authority deadline even while the API task is stalled.
pub trait Authority: Send + Sync + 'static {
    fn view(&self) -> View;
    fn finish_promotion(&self, hot: bool);
    /// Returns the highest already-issued serial. Only a confirmed later CAS counts.
    fn set_mirror(&self, marker: String) -> u64;
}

#[tonic::async_trait]
pub trait Peer: Send + Sync + 'static {
    async fn exchange(&self, data: Vec<u8>) -> anyhow::Result<Vec<u8>>;
}

pub fn nonce() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock predates Unix epoch")
        .as_millis() as u64
}
