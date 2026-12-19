//! The private, one-process workerd registry socket and the read-only CLI client.

use crate::membership::{endpoint, node_id};
use crate::now_ms;
use crate::rpc::{self, Outcome, command::Op, registry_client::RegistryClient};
use crate::transport::{Tls, channel};
use anyhow::{Result, bail, ensure};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, unix::UCred};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::{JoinSet, spawn_blocking};
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tonic::{
    Code, Status,
    transport::{Certificate, Channel, Identity},
};

const REQUEST_LIMIT: usize = 16 * 1024;
const REPLY_LIMIT: usize = 1024 * 1024;
const RPC_BUDGET: Duration = Duration::from_millis(1600);
const WRITE_MARGIN: Duration = Duration::from_millis(50);
const RELOAD_INTERVAL: Duration = Duration::from_secs(1);
const SKEW_MS: u64 = 2000;
const TTL_MS: u64 = 20_000;
pub const ERROR_LINE: &[u8] = b"{\"status\":\"error\"}\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    tls: Tls,
    endpoints: Vec<String>,
    address: String,
}

pub struct Client {
    source: Arc<Source>,
    channels: Channels,
    preferred: Option<usize>,
}

// The CA and endpoint order are fixed at startup. Only the two identity
// paths are followed again, including across projected-volume symlink swaps.
struct Source {
    config: Config,
    ca: Certificate,
}

#[derive(Clone)]
struct Channels {
    endpoints: Vec<RegistryClient<Channel>>,
    leaf: String,
}

impl Channels {
    async fn status(&self) -> Result<Vec<Option<rpc::Health>>> {
        let mut probes = JoinSet::new();
        for (i, mut client) in self.endpoints.iter().cloned().enumerate() {
            probes.spawn(async move {
                let probe = client.inspect(rpc::Empty {});
                let health = match timeout(Duration::from_millis(500), probe).await {
                    Ok(Ok(response)) => Some(response.into_inner()),
                    _ => None,
                };
                (i, health)
            });
        }
        let mut health = vec![None; self.endpoints.len()];
        while let Some(probe) = probes.join_next().await {
            let (i, result) = probe?;
            health[i] = result;
        }
        Ok(health)
    }
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Compare policy revisions within a probe, not across the rotation: adding
// the second leaf necessarily changes the policy, but not the writer.
fn agreed_identity(health: &[Option<rpc::Health>]) -> Option<&str> {
    let [Some(first), _, ..] = health else {
        return None;
    };
    (valid_digest(&first.client_identity_sha256)
        && valid_digest(&first.clients_sha256)
        && health.iter().all(|item| {
            item.as_ref().is_some_and(|h| {
                !h.clients_reload_failed
                    && h.clients_sha256 == first.clients_sha256
                    && h.client_identity_sha256 == first.client_identity_sha256
            })
        }))
    .then_some(&first.client_identity_sha256)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn stamp(path: &Path) -> Result<FileStamp> {
    let meta = fs::metadata(path)?;
    ensure!(meta.is_file(), "invalid TLS identity file");
    Ok(FileStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        modified: (meta.mtime(), meta.mtime_nsec()),
        changed: (meta.ctime(), meta.ctime_nsec()),
    })
}

impl Source {
    fn connect(&self, identity: Identity, leaf: String) -> Result<Channels> {
        let mut endpoints = Vec::with_capacity(self.config.endpoints.len());
        for url in &self.config.endpoints {
            endpoints.push(
                RegistryClient::new(channel(url, identity.clone(), self.ca.clone())?)
                    .max_decoding_message_size(REPLY_LIMIT)
                    .max_encoding_message_size(REQUEST_LIMIT),
            );
        }
        Ok(Channels { endpoints, leaf })
    }

    fn generation(&self) -> Result<[FileStamp; 2]> {
        let tls = &self.config.tls;
        Ok([stamp(&tls.cert)?, stamp(&tls.key)?])
    }

    // Never mark a failed generation as applied: the key may arrive later,
    // or the second daemon may authorize it without another file change.
    async fn changed(
        self: &Arc<Self>,
        active: &str,
        applied: &mut Option<[FileStamp; 2]>,
    ) -> Result<(Channels, [FileStamp; 2])> {
        loop {
            sleep(RELOAD_INTERVAL).await;
            let source = Arc::clone(self);
            let last = *applied;
            let read = spawn_blocking(move || -> Result<_> {
                let generation = source.generation()?;
                if Some(generation) == last {
                    return Ok(None);
                }
                Ok(Some((generation, source.config.tls.identity_with_leaf()?)))
            });
            let Ok(Some((generation, (identity, leaf)))) = read.await? else {
                continue;
            };
            if leaf == active {
                *applied = Some(generation);
            } else if let Ok(next) = self.connect(identity, leaf) {
                return Ok((next, generation));
            }
        }
    }

    async fn watch(
        self: Arc<Self>,
        initial: Channels,
        updates: mpsc::Sender<Channels>,
    ) -> Result<()> {
        // Capture the old identity while it is still authorized, even when
        // workerd is idle. Never infer it from a replacement certificate.
        let mut applied = None;
        let pinned = loop {
            let health = initial.status().await?;
            if let Some(id) = agreed_identity(&health) {
                break id.to_owned();
            }
            if health
                .iter()
                .all(|h| h.as_ref().is_some_and(|h| h.clients_sha256.is_empty()))
            {
                // Static ACL: no rotation evidence. Revisit only on change.
                self.changed(&initial.leaf, &mut applied).await?;
            } else {
                sleep(RELOAD_INTERVAL).await;
            }
        };
        let mut active = initial.leaf;
        drop(initial.endpoints);
        loop {
            let (next, generation) = self.changed(&active, &mut applied).await?;
            if agreed_identity(&next.status().await?) != Some(pinned.as_str()) {
                continue;
            }
            // Do not install a pair withdrawn while Inspect was in flight.
            let source = Arc::clone(&self);
            if spawn_blocking(move || source.generation()).await?.ok() != Some(generation) {
                continue;
            }
            active.clone_from(&next.leaf);
            applied = Some(generation);
            updates.send(next).await?;
        }
    }
}

impl Client {
    pub fn new(config: Config) -> Result<Self> {
        ensure!(
            endpoint(&config.address),
            "expected a host:port member address"
        );
        ensure!(!config.endpoints.is_empty(), "missing registry endpoints");
        for (i, url) in config.endpoints.iter().enumerate() {
            ensure!(
                !config.endpoints[..i].contains(url),
                "duplicate registry endpoint"
            );
        }
        let (identity, leaf) = config.tls.identity_with_leaf()?;
        let ca = config.tls.ca()?;
        let source = Arc::new(Source { config, ca });
        let channels = source.connect(identity, leaf)?;
        Ok(Self {
            source,
            channels,
            preferred: None,
        })
    }

    /// Preserve configuration order. An unreachable endpoint is not a standby.
    pub async fn status(&self) -> Result<Vec<Option<rpc::Health>>> {
        self.channels.status().await
    }

    async fn execute(&mut self, op: Op, deadline: Instant) -> Result<Vec<u8>> {
        let sent = now_ms();
        // Probe only on startup or after uncertainty. This is a routing hint;
        // Execute must independently authorize every operation, including reads.
        let first = match self.preferred.take() {
            Some(i) => i,
            None => {
                let health = self.status().await?;
                let mut leaders = health
                    .iter()
                    .enumerate()
                    .filter_map(|(i, h)| h.as_ref().filter(|h| h.role == "leader").map(|_| i));
                let Some(i) = leaders.next() else {
                    bail!("no registry leader available")
                };
                ensure!(
                    leaders.next().is_none(),
                    "multiple registry leaders reported"
                );
                i
            }
        };
        let (index, reply) = dispatch(first, self.channels.endpoints.len(), async |index| {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Status::deadline_exceeded("registry deadline elapsed"));
            }
            let mut request = tonic::Request::new(rpc::Command {
                op: Some(op.clone()),
            });
            request.set_timeout(remaining);
            self.channels.endpoints[index]
                .execute(request)
                .await
                .map(tonic::Response::into_inner)
        })
        .await?;
        let line = encode(&op, &reply, sent, now_ms())?;
        ensure!(Instant::now() < deadline, "registry deadline elapsed");
        self.preferred = Some(index);
        Ok(line)
    }

    pub async fn list(&mut self) -> Result<Vec<u8>> {
        let deadline = Instant::now() + RPC_BUDGET;
        timeout_at(deadline, self.execute(Op::List(rpc::Empty {}), deadline)).await?
    }

    pub async fn get(&mut self, node: String) -> Result<Vec<u8>> {
        ensure!(node_id(&node), "invalid node id");
        let deadline = Instant::now() + RPC_BUDGET;
        timeout_at(deadline, self.execute(Op::Get(rpc::Get { node }), deadline)).await?
    }

    /// The CLI sets a private umask before starting the runtime. Never unlink
    /// a pre-existing socket, even if it looks stale.
    pub async fn relay(&mut self, path: &Path) -> Result<()> {
        ensure!(path.is_absolute(), "registry socket path must be absolute");
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let listener = UnixListener::bind(path)?;
        let bound = fs::symlink_metadata(path)?;
        ensure!(
            bound.file_type().is_socket() && bound.uid() == rustix::process::geteuid().as_raw(),
            "invalid registry socket"
        );
        let _cleanup = SocketPath { path, bound };
        ensure!(
            _cleanup.bound.mode() & 0o777 == 0o600,
            "registry socket must have mode 0600"
        );
        let (tx, rx) = mpsc::channel(1);
        let watch = Arc::clone(&self.source).watch(self.channels.clone(), tx);
        tokio::select! {
            _ = interrupt.recv() => Ok(()),
            _ = terminate.recv() => Ok(()),
            result = watch, if self.channels.endpoints.len() >= 2 => result,
            result = self.serve(&listener, rx) => result,
        }
    }

    async fn serve(
        &mut self,
        listener: &UnixListener,
        mut updates: mpsc::Receiver<Channels>,
    ) -> Result<()> {
        let mut session = Session::default();
        let mut buffer = vec![0; REQUEST_LIMIT];
        loop {
            // Install between requests only. Neither the pinned session nor
            // the last successful route changes, and Execute is never raced.
            let (mut stream, _) = tokio::select! {
                biased;
                Some(channels) = updates.recv() => {
                    self.channels = channels;
                    eprintln!("client TLS identity reloaded");
                    continue;
                }
                accepted = listener.accept() => accepted?,
            };
            let deadline = Instant::now() + RPC_BUDGET;
            let result = timeout_at(deadline, async {
                let peer = stream.peer_cred()?;
                ensure!(
                    peer.pid().is_some_and(|pid| pid > 0)
                        && peer.uid() == rustix::process::geteuid().as_raw()
                        && session.peer.is_none_or(|bound| bound == peer),
                    "invalid registry peer"
                );
                let op = read_request(&mut stream, &mut buffer).await?;
                session.bind(peer, &op, &self.source.config.address)?;
                self.execute(op, deadline).await
            })
            .await;
            let line = match &result {
                Ok(Ok(line)) if Instant::now() < deadline => line.as_slice(),
                _ => ERROR_LINE,
            };
            // A disconnected workerd may have missed a committed write. Never
            // resubmit it, even if writing the very first response byte fails.
            let _ = timeout_at(deadline + WRITE_MARGIN, stream.write_all(line)).await;
        }
    }
}

// FailedPrecondition is reserved by the authenticated service for a refusal
// *before* executing the operation. No other status permits a second attempt.
async fn dispatch(
    first: usize,
    count: usize,
    mut send: impl AsyncFnMut(usize) -> Result<rpc::Reply, Status>,
) -> Result<(usize, rpc::Reply)> {
    for offset in 0..count {
        let index = (first + offset) % count;
        match send(index).await {
            Ok(reply) => return Ok((index, reply)),
            Err(status) if status.code() == Code::FailedPrecondition => continue,
            Err(status) => bail!("registry RPC failed: {}", status.code()),
        }
    }
    bail!("no registry leader available")
}

struct SocketPath<'a> {
    path: &'a Path,
    bound: fs::Metadata,
}

impl Drop for SocketPath<'_> {
    fn drop(&mut self) {
        if let Ok(current) = fs::symlink_metadata(self.path)
            && current.file_type().is_socket()
            && current.dev() == self.bound.dev()
            && current.ino() == self.bound.ino()
        {
            let _ = fs::remove_file(self.path);
        }
    }
}

#[derive(Default)]
struct Session {
    peer: Option<UCred>,
    owner: Option<(String, u64)>,
}

impl Session {
    fn bind(&mut self, peer: UCred, op: &Op, address: &str) -> Result<()> {
        match op {
            Op::Put(put) => {
                let Some(record) = &put.record else {
                    bail!("missing record")
                };
                ensure!(record.address == address, "foreign address");
                if let Some((node, instance)) = &self.owner {
                    ensure!(
                        node == &record.node && *instance == record.instance,
                        "foreign writer"
                    );
                } else {
                    ensure!(put.version.is_none(), "first write must create");
                    // Pin before dispatch: a lost response may still have committed.
                    self.owner = Some((record.node.clone(), record.instance));
                }
            }
            Op::Remove(_) => ensure!(self.owner.is_some(), "unbound writer"),
            Op::List(_) | Op::Get(_) => {}
        }
        self.peer = Some(peer);
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Request {
    Put {
        #[serde(deserialize_with = "record_from_map")]
        record: rpc::Record,
        // Null explicitly means create; an absent field is never a create.
        #[serde(deserialize_with = "Option::deserialize")]
        version: Option<String>,
    },
    Get {
        node: String,
    },
    List {},
    Remove {
        node: String,
        version: String,
    },
}

// Deriving Deserialize on a struct also accepts a positional array. The
// native contract requires an object with exactly these five distinct fields.
fn record_from_map<'de, D: Deserializer<'de>>(de: D) -> Result<rpc::Record, D::Error> {
    struct RecordMap;
    impl<'de> Visitor<'de> for RecordMap {
        type Value = rpc::Record;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a node record object")
        }

        fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
            #[derive(Deserialize)]
            #[serde(remote = "rpc::Record", deny_unknown_fields)]
            struct StrictRecord {
                node: String,
                instance: u64,
                address: String,
                draining: bool,
                expires_ms: u64,
            }
            StrictRecord::deserialize(MapAccessDeserializer::new(map))
        }
    }
    de.deserialize_map(RecordMap)
}

fn valid_record(record: &rpc::Record) -> bool {
    node_id(&record.node)
        && endpoint(&record.address)
        && (record.expires_ms >= TTL_MS || (record.expires_ms == 0 && record.draining))
}

fn decode(line: &[u8]) -> Result<Op> {
    match serde_json::from_slice(line)? {
        Request::Put { record, version } => {
            ensure!(valid_record(&record), "invalid node record");
            ensure!(
                version
                    .as_ref()
                    .map_or(record.expires_ms != 0, |v| !v.is_empty()),
                "invalid put version"
            );
            Ok(Op::Put(rpc::Put {
                record: Some(record),
                version,
            }))
        }
        Request::List {} => Ok(Op::List(rpc::Empty {})),
        Request::Get { node } if node_id(&node) => Ok(Op::Get(rpc::Get { node })),
        Request::Remove { node, version } if node_id(&node) && !version.is_empty() => {
            Ok(Op::Remove(rpc::Remove { node, version }))
        }
        _ => bail!("invalid registry request"),
    }
}

async fn read_request(stream: &mut (impl AsyncRead + Unpin), buffer: &mut [u8]) -> Result<Op> {
    let mut used = 0;
    while used < buffer.len() {
        let n = stream.read(&mut buffer[used..]).await?;
        ensure!(n > 0, "incomplete registry request");
        if let Some(end) = buffer[used..used + n].iter().position(|&b| b == b'\n') {
            ensure!(end + 1 == n, "trailing registry data");
            return decode(&buffer[..used + n]);
        }
        used += n;
    }
    bail!("registry request too large")
}

#[derive(Serialize)]
struct NativeReply<'a> {
    status: &'static str,
    clock_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    record: Option<&'a rpc::Record>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nodes: Option<&'a [String]>,
}

fn encode(op: &Op, reply: &rpc::Reply, sent: u64, received: u64) -> Result<Vec<u8>> {
    let clock = reply.clock_ms;
    ensure!(
        received >= sent
            && clock.is_multiple_of(1000)
            && received.abs_diff(clock) <= SKEW_MS
            && clock.saturating_add(999).saturating_sub(sent) <= SKEW_MS,
        "invalid registry clock"
    );
    let record = reply.record.as_ref();
    let version = reply.version.as_deref();
    let no_fields = record.is_none() && version.is_none() && reply.nodes.is_empty();
    let version_only = version.is_some_and(|v| !v.is_empty()) && reply.nodes.is_empty();
    let mut nodes = None;
    let status = match (op, Outcome::try_from(reply.status)?) {
        (Op::Get(_) | Op::Remove(_), Outcome::Missing) if no_fields => "missing",
        (Op::Put(_) | Op::Remove(_), Outcome::Conflict) if no_fields => "conflict",
        (Op::Remove(_), Outcome::Ok) if no_fields => "ok",
        (Op::Put(_), Outcome::Ok) if version_only && record.is_none() => "ok",
        (Op::Get(get), Outcome::Ok) if version_only => {
            let Some(r) = record else {
                bail!("missing registry record")
            };
            ensure!(
                r.node == get.node
                    && valid_record(r)
                    && r.expires_ms <= received.saturating_add(TTL_MS + 2 * SKEW_MS),
                "invalid registry record"
            );
            "ok"
        }
        (Op::List(_), Outcome::Ok) if record.is_none() && version.is_none() => {
            let mut unique = HashSet::with_capacity(reply.nodes.len());
            ensure!(
                reply
                    .nodes
                    .iter()
                    .all(|node| node_id(node) && unique.insert(node)),
                "invalid registry listing"
            );
            nodes = Some(reply.nodes.as_slice());
            "ok"
        }
        _ => bail!("registry operation failed"),
    };
    let mut line = serde_json::to_vec(&NativeReply {
        status,
        clock_ms: clock,
        record,
        version,
        nodes,
    })?;
    line.push(b'\n');
    ensure!(line.len() <= REPLY_LIMIT, "registry reply too large");
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    const NODE: &str = "0123456789abcdef0123456789abcdef";
    const ADDRESS: &str = "127.0.0.1:4000";
    const RECORD: &str = r#"{"node":"0123456789abcdef0123456789abcdef","instance":18446744073709551615,"address":"127.0.0.1:4000","draining":false,"expires_ms":120000}"#;

    fn put(version: &str) -> String {
        format!(r#"{{"op":"put","record":{RECORD},"version":{version}}}"#)
    }

    #[test]
    fn rotation_requires_one_writer_and_a_clean_policy_on_both_nodes() {
        let old = rpc::Health {
            client_identity_sha256: "a".repeat(64),
            clients_sha256: "b".repeat(64),
            ..Default::default()
        };
        let pair = |h: &rpc::Health| [Some(h.clone()), Some(h.clone())];
        let initial = pair(&old);
        let id = agreed_identity(&initial).unwrap();
        let next = rpc::Health {
            clients_sha256: "c".repeat(64),
            ..old.clone()
        };
        assert_eq!(agreed_identity(&pair(&next)), Some(id));
        assert_eq!(agreed_identity(&[Some(next.clone())]), None);
        assert_eq!(agreed_identity(&[Some(next.clone()), None]), None);
        assert_eq!(agreed_identity(&[Some(old), Some(next.clone())]), None);
        let mut other = next.clone();
        other.client_identity_sha256 = "d".repeat(64);
        assert_ne!(agreed_identity(&pair(&other)), Some(id));
        assert_eq!(agreed_identity(&[Some(next.clone()), Some(other)]), None);
        let mut failed = next.clone();
        failed.clients_reload_failed = true;
        assert_eq!(agreed_identity(&[Some(next.clone()), Some(failed)]), None);
        for invalid in ["", "1234", &"G".repeat(64)] {
            let mut bad = next.clone();
            bad.clients_sha256 = invalid.into();
            assert_eq!(agreed_identity(&pair(&bad)), None);
            bad = next.clone();
            bad.client_identity_sha256 = invalid.into();
            assert_eq!(agreed_identity(&pair(&bad)), None);
        }
    }

    #[test]
    fn create_requires_an_explicit_null_and_a_complete_object() {
        let create = put("null");
        let Op::Put(request) = decode(create.as_bytes()).unwrap() else {
            panic!()
        };
        assert_eq!(request.version, None);
        assert_eq!(request.record.unwrap().instance, u64::MAX);
        for malformed in [
            format!(r#"{{"op":"put","record":{RECORD}}}"#),
            put(r#""""#),
            put("null,\"version\":null"),
            create.replace("\"instance\":", "\"instance\":1,\"instance\":"),
            create.replace("\"instance\":", "\"extra\":1,\"instance\":"),
            create.replace("\"draining\":false,", ""),
            create.replace("false", "0"),
            create.replace("120000", "0"),
            create.replace(RECORD, &format!(r#"["{NODE}",1,"{ADDRESS}",false,120000]"#)),
            r#"{"op":"list","op":"list"}"#.into(),
            r#"{"op":"list","namespace":"other"}"#.into(),
            r#"{"op":"get","node":"a"}"#.into(),
            format!(r#"{{"op":"remove","node":"{NODE}","version":null}}"#),
        ] {
            assert!(
                decode(malformed.as_bytes()).is_err(),
                "accepted {malformed}"
            );
        }
    }

    #[tokio::test]
    async fn incomplete_oversized_or_pipelined_requests_are_rejected() {
        let mut buf = [0; 64];
        for input in [
            "{\"op\":\"list\"}",
            "{\"op\":\"list\"}\n{}\n",
            &format!("{}{{\"op\":\"list\"}}\n", " ".repeat(64)),
        ] {
            assert!(read_request(&mut input.as_bytes(), &mut buf).await.is_err());
        }
    }

    #[tokio::test]
    async fn writer_is_pinned_before_any_response() {
        let (socket, _other) = UnixStream::pair().unwrap();
        let peer = socket.peer_cred().unwrap();
        let mut session = Session::default();
        let create = decode(put("null").as_bytes()).unwrap();
        let update = decode(put(r#""v1""#).as_bytes()).unwrap();
        assert!(session.bind(peer, &update, ADDRESS).is_err());
        assert!(session.bind(peer, &create, "127.0.0.1:4001").is_err());
        session.bind(peer, &create, ADDRESS).unwrap();
        let foreign = decode(put("null").replace(&u64::MAX.to_string(), "7").as_bytes()).unwrap();
        assert!(session.bind(peer, &foreign, ADDRESS).is_err());
        session.bind(peer, &update, ADDRESS).unwrap();
    }

    fn response(op: &Op, reply: rpc::Reply) -> Vec<u8> {
        encode(op, &reply, 100_000, 100_001).unwrap_or_else(|_| ERROR_LINE.to_vec())
    }

    #[test]
    fn native_lines_keep_empty_lists_and_omit_unrelated_fields() {
        let ok = rpc::Reply {
            status: Outcome::Ok as i32,
            clock_ms: 100_000,
            ..Default::default()
        };
        let list = Op::List(rpc::Empty {});
        let get = Op::Get(rpc::Get { node: NODE.into() });
        let create = decode(put("null").as_bytes()).unwrap();
        let remove = Op::Remove(rpc::Remove {
            node: NODE.into(),
            version: "v1".into(),
        });
        assert_eq!(
            response(&list, ok.clone()),
            b"{\"status\":\"ok\",\"clock_ms\":100000,\"nodes\":[]}\n"
        );
        assert_eq!(
            response(&remove, ok.clone()),
            b"{\"status\":\"ok\",\"clock_ms\":100000}\n"
        );
        let saved = rpc::Reply {
            version: Some("v1".into()),
            ..ok.clone()
        };
        assert_eq!(
            response(&create, saved.clone()),
            b"{\"status\":\"ok\",\"clock_ms\":100000,\"version\":\"v1\"}\n"
        );
        let Op::Put(put) = &create else { panic!() };
        let found = rpc::Reply {
            record: put.record.clone(),
            ..saved
        };
        assert_eq!(
            response(&get, found),
            format!(
                "{{\"status\":\"ok\",\"clock_ms\":100000,\"record\":{RECORD},\"version\":\"v1\"}}\n"
            )
            .as_bytes()
        );
        let missing = rpc::Reply {
            status: Outcome::Missing as i32,
            ..ok.clone()
        };
        assert_eq!(
            response(&get, missing.clone()),
            b"{\"status\":\"missing\",\"clock_ms\":100000}\n"
        );
        assert_eq!(response(&list, missing), b"{\"status\":\"error\"}\n");
        let conflict = rpc::Reply {
            status: Outcome::Conflict as i32,
            ..ok.clone()
        };
        assert_eq!(
            response(&create, conflict),
            b"{\"status\":\"conflict\",\"clock_ms\":100000}\n"
        );
        assert_eq!(response(&get, ok.clone()), ERROR_LINE);
        assert_eq!(
            response(
                &list,
                rpc::Reply {
                    nodes: vec![NODE.into(), NODE.into()],
                    ..ok.clone()
                }
            ),
            ERROR_LINE
        );
        assert_eq!(
            response(
                &list,
                rpc::Reply {
                    status: Outcome::Error as i32,
                    ..ok.clone()
                }
            ),
            ERROR_LINE
        );
        assert!(encode(&list, &ok, 98_998, 100_000).is_err());
        assert!(encode(&list, &ok, 100_000, 102_001).is_err());
    }

    #[tokio::test]
    async fn only_explicit_pre_execution_refusal_allows_another_attempt() {
        let mut attempts = Vec::new();
        let result = dispatch(1, 2, async |index| {
            attempts.push(index);
            Err(Status::unavailable("reply lost after commit"))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts, [1]);
        attempts.clear();
        let (index, _) = dispatch(1, 2, async |index| {
            attempts.push(index);
            if index == 1 {
                Err(Status::failed_precondition("not leader"))
            } else {
                Ok(rpc::Reply::default())
            }
        })
        .await
        .unwrap();
        assert_eq!(index, 0);
        assert_eq!(attempts, [1, 0]);
    }
}
