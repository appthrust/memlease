use crate::{
    Peer,
    rpc::{Frame, mirror_client::MirrorClient},
};
use anyhow::{Result, ensure};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig,
};

const HANDSHAKE: Duration = Duration::from_secs(2);
const PEM_LIMIT: usize = 64 * 1024;
const REPLICA_TIMEOUT: Duration = Duration::from_millis(320);
pub const MAX_FRAME: usize = 4 << 20;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

fn read_pem(path: &Path) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= PEM_LIMIT as u64,
        "invalid TLS identity file"
    );
    let mut bytes = Vec::with_capacity(meta.len() as usize + 1);
    file.take(PEM_LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= PEM_LIMIT, "TLS identity file too large");
    Ok(bytes)
}

impl Tls {
    pub(crate) fn identity_with_leaf(&self) -> Result<(Identity, String)> {
        let cert = read_pem(&self.cert)?;
        let leaf = CertificateDer::from_pem_slice(&cert)?;
        let pin = format!("{:x}", Sha256::digest(leaf.as_ref()));
        Ok((Identity::from_pem(cert, read_pem(&self.key)?), pin))
    }

    pub(crate) fn ca(&self) -> Result<Certificate> {
        Ok(Certificate::from_pem(fs::read(&self.ca)?))
    }

    pub fn server_with_leaf(&self) -> Result<(ServerTlsConfig, String)> {
        let (identity, leaf) = self.identity_with_leaf()?;
        let server = ServerTlsConfig::new()
            .identity(identity)
            .client_ca_root(self.ca()?)
            .timeout(HANDSHAKE);
        Ok((server, leaf))
    }

    pub fn channel(&self, endpoint: &str) -> Result<Channel> {
        let (identity, _) = self.identity_with_leaf()?;
        channel(endpoint, identity, self.ca()?)
    }
}

pub(crate) fn channel(endpoint: &str, identity: Identity, ca: Certificate) -> Result<Channel> {
    let ep = Endpoint::from_shared(endpoint.to_owned())?;
    ensure!(
        ep.uri().scheme_str() == Some("https") && ep.uri().host().is_some(),
        "an HTTPS endpoint is required"
    );
    let tls = ClientTlsConfig::new()
        .identity(identity)
        .ca_certificate(ca)
        .timeout(HANDSHAKE);
    Ok(ep
        .connect_timeout(HANDSHAKE)
        .tls_config(tls)?
        .connect_lazy())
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
