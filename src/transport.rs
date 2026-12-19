use crate::{
    Peer,
    rpc::{Frame, mirror_client::MirrorClient},
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use std::{fs, path::PathBuf, time::Duration};
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig,
};

const HANDSHAKE: Duration = Duration::from_secs(2);
const REPLICA_TIMEOUT: Duration = Duration::from_millis(320);
pub const MAX_FRAME: usize = 4 << 20;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl Tls {
    fn identity(&self) -> Result<Identity> {
        Ok(Identity::from_pem(
            fs::read(&self.cert)?,
            fs::read(&self.key)?,
        ))
    }

    fn ca(&self) -> Result<Certificate> {
        Ok(Certificate::from_pem(fs::read(&self.ca)?))
    }

    pub fn server(&self) -> Result<ServerTlsConfig> {
        Ok(ServerTlsConfig::new()
            .identity(self.identity()?)
            .client_ca_root(self.ca()?)
            .timeout(HANDSHAKE))
    }

    pub fn channel(&self, endpoint: &str) -> Result<Channel> {
        let ep = Endpoint::from_shared(endpoint.to_owned())?;
        ensure!(
            ep.uri().scheme_str() == Some("https") && ep.uri().host().is_some(),
            "an HTTPS endpoint is required"
        );
        let tls = ClientTlsConfig::new()
            .identity(self.identity()?)
            .ca_certificate(self.ca()?)
            .timeout(HANDSHAKE);
        Ok(ep
            .connect_timeout(HANDSHAKE)
            .tls_config(tls)?
            .connect_lazy())
    }
}

pub struct RemotePeer(MirrorClient<Channel>);

impl RemotePeer {
    pub fn new(channel: Channel) -> Self {
        Self(
            MirrorClient::new(channel)
                .max_decoding_message_size(MAX_FRAME)
                .max_encoding_message_size(MAX_FRAME + 8),
        )
    }
}

#[tonic::async_trait]
impl Peer for RemotePeer {
    async fn exchange(&self, data: Vec<u8>) -> Result<Vec<u8>> {
        ensure!(data.len() <= MAX_FRAME, "replica frame too large");
        let mut client = self.0.clone();
        let reply =
            tokio::time::timeout(REPLICA_TIMEOUT, client.exchange(Frame { data })).await??;
        Ok(reply.into_inner().data)
    }
}
