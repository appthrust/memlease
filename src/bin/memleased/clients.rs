use anyhow::{Context, Result, bail, ensure};
use memlease::{ClientId, membership::valid_client, rpc::Health};
use rustix::fs::{Mode, OFlags, open};
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{MissedTickBehavior, interval};
use tonic::Status;

const LIMIT: u64 = 1024 * 1024;
const POLL: Duration = Duration::from_millis(200);

// Omission is optional, explicit null is not a valid map or fingerprint.
pub(super) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(de).map(Some)
}

struct Grant {
    id: ClientId,
    next: Option<String>,
}

// As in the native request decoder, reject positional arrays for named fields.
impl<'de> Deserialize<'de> for Grant {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct GrantMap;
        impl<'de> Visitor<'de> for GrantMap {
            type Value = Grant;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a client permission object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Grant, M::Error> {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Fields {
                    namespace: String,
                    slot: String,
                    address: String,
                    #[serde(default, deserialize_with = "present")]
                    next_sha256: Option<String>,
                }
                let fields = Fields::deserialize(MapAccessDeserializer::new(map))?;
                Ok(Grant {
                    id: ClientId {
                        namespace: fields.namespace,
                        slot: fields.slot,
                        address: fields.address,
                    },
                    next: fields.next_sha256,
                })
            }
        }
        de.deserialize_map(GrantMap)
    }
}

// Keep every entry until validation: deserializing directly to a HashMap
// would silently let a later occurrence of a pin replace the first.
pub(super) struct Entries(Vec<(String, Grant)>);

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct EntriesMap;
        impl<'de> Visitor<'de> for EntriesMap {
            type Value = Entries;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a client permission map")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Entries, M::Error> {
                let mut entries = Vec::new();
                while let Some(entry) = map.next_entry()? {
                    entries.push(entry);
                }
                Ok(Entries(entries))
            }
        }
        de.deserialize_map(EntriesMap)
    }
}

fn valid_pin(pin: &str) -> bool {
    pin.len() == 64
        && pin
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

struct Acl {
    clients: HashMap<String, ClientId>,
    sha256: String,
}

impl Entries {
    fn validate(self, peer: &str, own: &str, file: Option<&[u8]>) -> Result<Acl> {
        ensure!(file.is_some() || !self.0.is_empty(), "empty client ACL");
        let mut slots = HashSet::new();
        let mut addresses = HashSet::new();
        for (_, grant) in &self.0 {
            let id = &grant.id;
            ensure!(valid_client(id), "invalid namespace, slot or address");
            ensure!(
                slots.insert((&id.namespace, &id.slot))
                    && addresses.insert((&id.namespace, &id.address)),
                "duplicate slot or endpoint within namespace"
            );
        }
        let mut clients = HashMap::with_capacity(self.0.len());
        let mut insert = |pin: String, id: ClientId| -> Result<()> {
            ensure!(
                valid_pin(&pin) && pin != peer && pin != own && clients.insert(pin, id).is_none(),
                "invalid or overlapping client fingerprint"
            );
            Ok(())
        };
        for (pin, grant) in self.0 {
            if let Some(next) = grant.next {
                ensure!(file.is_some(), "rotation requires --clients-file");
                insert(next, grant.id.clone())?;
            }
            insert(pin, grant.id)?;
        }
        Ok(Acl {
            clients,
            sha256: file
                .map(|bytes| format!("{:x}", Sha256::digest(bytes)))
                .unwrap_or_default(),
        })
    }
}

// A single reader stages only the latest good image and the latest read
// status. A long-running delta must not leave a queue of stale grants to replay.
#[derive(Default)]
struct Pending {
    replacement: Option<Acl>,
    failed: bool,
}

pub(super) struct Access {
    active: Acl,
    failed: bool,
    pending: Option<Arc<Mutex<Pending>>>,
}

impl Access {
    pub(super) fn start(
        entries: Option<Entries>,
        path: Option<PathBuf>,
        peer: &str,
        own: String,
    ) -> Result<Self> {
        ensure!(
            valid_pin(peer) && peer != own,
            "invalid peer certificate fingerprint"
        );
        match (entries, path) {
            (Some(entries), None) => Ok(Self {
                active: entries.validate(peer, &own, None)?,
                failed: false,
                pending: None,
            }),
            (None, Some(path)) => {
                let (access, source) = Source::open(path, peer, own)
                    .map_err(|_| anyhow::anyhow!("invalid or unreadable clients file"))?;
                tokio::spawn(source.watch());
                Ok(access)
            }
            _ => bail!("specify exactly one of config.clients and --clients-file"),
        }
    }

    // Called only under the registry lock, including before each RPC lookup.
    pub(super) fn apply_pending(&mut self) {
        if let Some(pending) = &self.pending {
            let mut update = pending.lock().unwrap();
            self.failed = update.failed;
            if let Some(next) = update.replacement.take() {
                drop(update);
                self.active = next;
            }
        }
    }

    pub(super) fn authorize(&mut self, pin: Option<&str>) -> Result<&ClientId, Status> {
        self.apply_pending();
        pin.and_then(|key| self.active.clients.get(key))
            .ok_or_else(|| Status::permission_denied("unknown member certificate"))
    }

    pub(super) fn inspect(&mut self, pin: Option<&str>, health: &mut Health) -> Result<(), Status> {
        let id = self.authorize(pin)?;
        health.client_identity_sha256 = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(id).expect("serialize client identity"))
        );
        health.clients_sha256.clone_from(&self.active.sha256);
        health.clients_reload_failed = self.failed;
        Ok(())
    }
}

struct Source {
    path: PathBuf,
    peer: String,
    own: String,
    seen: Option<Metadata>,
    pending: Arc<Mutex<Pending>>,
}

fn same_revision(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

impl Source {
    fn open(path: PathBuf, peer: &str, own: String) -> Result<(Access, Self)> {
        let mut source = Self {
            path,
            peer: peer.into(),
            own,
            seen: None,
            pending: Arc::default(),
        };
        let access = Access {
            active: source.read()?.context("missing initial ACL")?,
            failed: false,
            pending: Some(source.pending.clone()),
        };
        Ok((access, source))
    }

    fn read(&mut self) -> Result<Option<Acl>> {
        // Open the projected path anew; Kubernetes swaps the parent symlink.
        // Never block waiting for a writer if a FIFO is substituted.
        let previous = self.seen.take();
        let file = File::from(open(
            &self.path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        )?);
        let before = file.metadata()?;
        ensure!(
            before.is_file() && before.len() <= LIMIT,
            "invalid ACL file"
        );
        if previous
            .as_ref()
            .is_some_and(|old| same_revision(old, &before))
        {
            self.seen = previous;
            return Ok(None);
        }
        self.read_revision(file, before).map(Some)
    }

    fn read_revision(&mut self, file: File, before: Metadata) -> Result<Acl> {
        let mut bytes = Vec::with_capacity(before.len() as usize);
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == before.len(),
            "ACL changed during read"
        );
        let result = serde_json::from_slice::<Entries>(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid ACL JSON"))
            .and_then(|entries| entries.validate(&self.peer, &self.own, Some(&bytes)));
        ensure!(
            same_revision(&before, &fs::metadata(&self.path)?),
            "ACL replaced during read"
        );
        self.seen = Some(before);
        result
    }

    fn poll(&mut self) {
        match self.read() {
            Ok(None) => {}
            Ok(Some(next)) => {
                *self.pending.lock().unwrap() = Pending {
                    replacement: Some(next),
                    failed: false,
                };
            }
            Err(_) => self.pending.lock().unwrap().failed = true,
        }
    }

    async fn watch(mut self) {
        let mut timer = interval(POLL);
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            self = tokio::task::spawn_blocking(move || {
                self.poll();
                self
            })
            .await
            .expect("clients reader stopped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tonic::Code;

    const CLIENT: &str = r#"{"namespace":"demo","slot":"0","address":"a:4000"}"#;
    const OTHER: &str = r#"{"namespace":"demo","slot":"1","address":"b:4000"}"#;

    fn document(pin: &str, grant: &str) -> String {
        format!(r#"{{"{pin}":{grant}}}"#)
    }

    fn rotating(grant: &str, next: &str) -> String {
        format!(r#"{{"next_sha256":"{next}",{}"#, &grant[1..])
    }

    fn parse(input: &str) -> Result<Acl> {
        serde_json::from_str::<Entries>(input)?.validate(
            &"e".repeat(64),
            &"f".repeat(64),
            Some(input.as_bytes()),
        )
    }

    #[test]
    fn rotation_is_one_identity_and_slot_uniqueness_is_namespace_local() {
        let [old, new, other] = ["a", "b", "c"].map(|s| s.repeat(64));
        let rotation = rotating(CLIENT, &new);
        let second = CLIENT.replace("demo", "other");
        let acl = parse(&format!(r#"{{"{old}":{rotation},"{other}":{second}}}"#)).unwrap();
        assert_eq!(acl.clients[&old], acl.clients[&new]);
        assert_eq!(acl.clients[&new].namespace, "demo");
        assert_eq!(acl.clients[&other].namespace, "other");
        assert!(parse("{}").unwrap().clients.is_empty());
    }

    #[test]
    fn reject_ambiguous_names_overlaps_and_non_object_permissions() {
        let [a, b, c, peer, own] = ["a", "b", "c", "e", "f"].map(|s| s.repeat(64));
        let rotation = rotating(CLIENT, &b);
        let second = rotating(OTHER, &b);
        for input in [
            String::from("[]"),
            String::from("null"),
            String::from(r#"{"clients":{}}"#),
            document(&a, r#"["demo","0","a:4000"]"#),
            document(&a, r#"{"namespace":"demo","slot":"0"}"#),
            document(&a, &CLIENT.replace("a:4000", "a:0")),
            document(&a, &CLIENT.replace("demo", " ")),
            document(&a, &CLIENT.replace('{', r#"{"extra":true,"#)),
            document(&a, &CLIENT.replace('{', r#"{"slot":"other","#)),
            document(&a, &CLIENT.replace('{', r#"{"next_sha256":null,"#)),
            document(&a, &rotating(&rotation, &c)),
            document(&a.to_uppercase(), CLIENT),
            document(&peer, CLIENT),
            document(&own, CLIENT),
            document(&a, &rotating(CLIENT, "")),
            document(&a, &rotating(CLIENT, &a)),
            document(&a, &rotating(CLIENT, &peer)),
            document(&a, &rotating(CLIENT, &own)),
            format!(r#"{{"{a}":{CLIENT},"{a}":{OTHER}}}"#),
            format!(r#"{{"{a}":{rotation},"{b}":{OTHER}}}"#),
            format!(r#"{{"{b}":{OTHER},"{a}":{rotation}}}"#),
            format!(r#"{{"{a}":{rotation},"{c}":{second}}}"#),
            format!(r#"{{"{a}":{CLIENT},"{b}":{}}}"#, OTHER.replace("b:", "a:")),
            format!(r#"{{"{a}":{CLIENT},"{b}":{}}}"#, OTHER.replace('1', "0")),
            format!("{}{{}}", document(&a, CLIENT)),
        ] {
            assert!(parse(&input).is_err(), "accepted {input}");
        }
    }

    #[test]
    fn a_null_clients_key_is_not_an_omitted_static_acl() {
        let mut config = serde_json::json!({
            "listen": "127.0.0.1:4000",
            "peer": "https://peer",
            "peer_sha256": "e".repeat(64),
            "tls": {"ca":"ca","cert":"cert","key":"key"},
            "election": {
                "api":"https://api","namespace":"demo","name":"lease",
                "uid":"id","ca":"ca","token":"token"
            }
        });
        let absent: crate::Config = serde_json::from_value(config.clone()).unwrap();
        assert!(absent.clients.is_none());
        config["clients"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<crate::Config>(config).is_err());
    }

    #[test]
    fn static_permissions_are_required_nonempty_and_exclusive() {
        let [a, b, peer, own] = ["a", "b", "e", "f"].map(|s| s.repeat(64));
        let start = |input: Option<&str>, path| {
            let entries = input.map(|s| serde_json::from_str(s).unwrap());
            Access::start(entries, path, &peer, own.clone())
        };
        let plain = document(&a, CLIENT);
        assert!(start(None, None).is_err());
        assert!(start(Some("{}"), None).is_err());
        assert!(start(Some(&plain), Some("clients.json".into())).is_err());
        assert!(start(Some(&document(&a, &rotating(CLIENT, &b))), None).is_err());
        let mut access = start(Some(&plain), None).unwrap();
        let mut health = Health::default();
        access.inspect(Some(&a), &mut health).unwrap();
        assert!(health.clients_sha256.is_empty());
        assert!(!health.clients_reload_failed);
        assert_eq!(
            health.client_identity_sha256,
            format!("{:x}", Sha256::digest(CLIENT))
        );
    }

    struct Projection(PathBuf);

    impl Projection {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(memlease::nonce());
            fs::create_dir(&dir).unwrap();
            symlink("..data/clients.json", dir.join("clients.json")).unwrap();
            Self(dir)
        }

        fn replace(&self, contents: &str) {
            let dir = self.0.join(memlease::nonce());
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("clients.json"), contents).unwrap();
            let tmp = self.0.join("..new");
            symlink(dir, &tmp).unwrap();
            fs::rename(tmp, self.0.join("..data")).unwrap();
        }
    }

    impl Drop for Projection {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn projected_file_rejects_stale_reads_and_revokes_on_the_next_lookup() {
        let [old, new, peer, own] = ["a", "b", "e", "f"].map(|s| s.repeat(64));
        let projection = Projection::new();
        let path = projection.0.join("clients.json");
        projection.replace(&document(&old, CLIENT));
        let (mut access, mut source) = Source::open(path.clone(), &peer, own).unwrap();
        assert!(source.read().unwrap().is_none());
        let mut health = Health::default();
        access.inspect(Some(&old), &mut health).unwrap();
        let identity = health.client_identity_sha256.clone();

        let rotation = format!("{}\n", document(&old, &rotating(CLIENT, &new)));
        projection.replace(&rotation);
        source.poll();
        for pin in [&old, &new] {
            access.inspect(Some(pin), &mut health).unwrap();
            assert_eq!(health.client_identity_sha256, identity);
            assert_eq!(
                health.clients_sha256,
                format!("{:x}", Sha256::digest(&rotation))
            );
        }

        let stale = File::open(&path).unwrap();
        let before = stale.metadata().unwrap();
        projection.replace(&document(&new, CLIENT));
        assert!(source.read_revision(stale, before).is_err());
        source.poll();
        assert_eq!(
            access.inspect(Some(&old), &mut health).unwrap_err().code(),
            Code::PermissionDenied
        );
        access.authorize(Some(&new)).unwrap();

        // Two updates while a delta holds the registry lock: don't replay
        // the intermediate grant when the queued request finally enters.
        projection.replace(&rotation);
        source.poll();
        projection.replace("{}");
        source.poll();
        for pin in [&old, &new] {
            assert_eq!(
                access.authorize(Some(pin)).unwrap_err().code(),
                Code::PermissionDenied
            );
        }
    }

    #[test]
    fn invalid_or_missing_projection_fails_closed_at_boot_and_retains_last_good_on_reload() {
        let [a, peer, own] = ["a", "e", "f"].map(|s| s.repeat(64));
        let projection = Projection::new();
        let path = projection.0.join("clients.json");
        let initial = || Access::start(None, Some(path.clone()), &peer, own.clone());
        assert!(initial().is_err());
        projection.replace(&document(&a, r#"{"unknown":true}"#));
        let error = initial().err().unwrap();
        assert_eq!(format!("{error:#}"), "invalid or unreadable clients file");
        let mut good = document(&a, CLIENT);
        good.extend(std::iter::repeat_n(' ', LIMIT as usize - good.len()));
        let oversized = format!("{good} ");
        projection.replace(&oversized);
        assert!(initial().is_err());

        projection.replace(&good);
        let (mut access, mut source) = Source::open(path, &peer, own).unwrap();
        let mut health = Health::default();
        let digest = format!("{:x}", Sha256::digest(&good));
        for bad in [None, Some("{"), Some(oversized.as_str())] {
            if let Some(bytes) = bad {
                projection.replace(bytes);
            } else {
                fs::remove_file(projection.0.join("..data")).unwrap();
            }
            source.poll();
            access.inspect(Some(&a), &mut health).unwrap();
            assert!(health.clients_reload_failed);
            assert_eq!(health.clients_sha256, digest);
        }
        projection.replace(&document(&a, CLIENT));
        source.poll();
        access.inspect(Some(&a), &mut health).unwrap();
        assert!(!health.clients_reload_failed);
        assert_ne!(health.clients_sha256, digest);
    }
}
