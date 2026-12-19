//! Membership is volatile. The caller serializes requests, advances the clock
//! on reads too, and publishes a prepared change only after replication.

use crate::{
    ClientId, nonce,
    rpc::{self, Outcome, Record, Reply, command::Op},
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

const TTL_MS: u64 = 20_000;
const SKEW_MS: u64 = 2_000;
const GC_MS: u64 = 10 * TTL_MS;

// Reserve room for a complete JSON snapshot in a 4 MiB mirror frame, even
// with maximum-length names and endpoints. Never evict a node or tombstone
// to make room: at capacity only new admissions fail.
const MAX_NAME_BYTES: usize = 128;
const MAX_NAMESPACES: usize = 1024;
const MAX_NAMESPACE_NODES: usize = 1024;
const MAX_TOTAL_NODES: usize = 3072;

#[derive(Debug, Serialize, Deserialize)]
#[serde(try_from = "Snapshot")]
pub struct Registry {
    term: String,
    last_ms: u64,
    namespaces: BTreeMap<String, Namespace>,
    #[serde(skip)]
    total_nodes: usize,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Namespace {
    domain: String,
    // Every change advances revision. Only puts issue CAS versions, so the
    // number of versions issued is revision minus the number of removals.
    revision: u64,
    #[serde(deserialize_with = "unique_map")]
    members: BTreeMap<String, Member>,
    #[serde(deserialize_with = "unique_map")]
    removed: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    slot: String,
    record: Record,
    version: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    term: String,
    now_ms: u64,
    id: ClientId,
    domain: String,
    revision: u64,
    mutation: Mutation,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Mutation {
    Put {
        record: Record,
        // Require an explicit null for a create, never infer it from an
        // incomplete update packet.
        #[serde(deserialize_with = "Deserialize::deserialize")]
        previous: Option<String>,
        version: String,
    },
    Remove {
        node: String,
        version: String,
    },
}

fn name(s: &str) -> bool {
    s.len() <= MAX_NAME_BYTES && !s.trim().is_empty() && !s.chars().any(char::is_control)
}

pub(crate) fn node_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn endpoint(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    if port.len() > 5
        || port.starts_with('0')
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().is_err()
    {
        return false;
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return ip.parse::<Ipv6Addr>().is_ok();
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.bytes().all(|b| b == b'.' || b.is_ascii_digit()) {
        return host.parse::<Ipv4Addr>().is_ok();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub fn valid_client(id: &ClientId) -> bool {
    name(&id.namespace) && name(&id.slot) && endpoint(&id.address)
}

fn parse_version<'a>(version: &'a str, domain: &str) -> Option<(&'a str, u64)> {
    let (prefix, number) = version.rsplit_once(':')?;
    let (term, scope) = prefix.rsplit_once(':')?;
    if scope != domain
        || !name(term)
        || !number.as_bytes().first()?.is_ascii_digit()
        || number.starts_with('0')
    {
        return None;
    }
    Some((term, number.parse().ok()?))
}

fn reply(now: u64, status: Outcome) -> Reply {
    Reply {
        status: status as i32,
        clock_ms: now / 1000 * 1000,
        ..Reply::default()
    }
}

impl Namespace {
    fn sequence(&self) -> u64 {
        self.revision - self.removed.len() as u64
    }

    fn owns(&self, version: &str) -> bool {
        parse_version(version, &self.domain).is_some_and(|(_, n)| n <= self.sequence())
    }

    fn count(&self) -> usize {
        self.members.len() + self.removed.len()
    }

    fn check_remove(
        &self,
        id: &ClientId,
        node: &str,
        version: &str,
        now: u64,
    ) -> Result<(), Outcome> {
        // Only a surviving member may report that the dead node no longer
        // has alarms. Neither time nor listing alone authorizes collection.
        if !node_id(node)
            || !self.owns(version)
            || !self.members.values().any(|m| {
                m.slot == id.slot
                    && m.record.address == id.address
                    && m.record.expires_ms > now.saturating_add(3 * SKEW_MS)
            })
        {
            return Err(Outcome::Error);
        }
        let Some(old) = self.members.get(node) else {
            return Err(if self.removed.get(node).is_some_and(|v| v == version) {
                Outcome::Missing
            } else {
                Outcome::Error
            });
        };
        if old.version != version {
            return Err(Outcome::Conflict);
        }
        if old.record.expires_ms.saturating_add(GC_MS) >= now {
            return Err(Outcome::Error);
        }
        Ok(())
    }
}

impl Registry {
    pub fn new(term: String) -> Self {
        Self {
            term,
            last_ms: 0,
            namespaces: BTreeMap::new(),
            total_nodes: 0,
        }
    }

    pub(crate) fn term(&self) -> &str {
        &self.term
    }

    pub fn reterm(&mut self, term: String) {
        self.term = term;
    }

    pub fn last_ms(&self) -> u64 {
        self.last_ms
    }

    pub fn advance(&mut self, now: u64) -> bool {
        if now < self.last_ms {
            return false;
        }
        self.last_ms = now;
        true
    }

    fn accepts(&self, id: &ClientId, now: u64) -> bool {
        now >= self.last_ms && name(self.term()) && valid_client(id)
    }

    fn check_put(
        &self,
        ns: Option<&Namespace>,
        id: &ClientId,
        record: &Record,
        previous: Option<&str>,
        now: u64,
    ) -> Result<(), Outcome> {
        let expires = record.expires_ms;
        if !node_id(&record.node)
            || record.address != id.address
            || (expires == 0 && !record.draining)
            || (expires != 0 && expires.saturating_sub(now).abs_diff(TTL_MS) > SKEW_MS)
        {
            return Err(Outcome::Error);
        }
        if let Some(version) = previous {
            let ns = ns.ok_or(Outcome::Error)?;
            let old = ns.members.get(&record.node).ok_or(Outcome::Error)?;
            if old.slot != id.slot
                || old.record.instance != record.instance
                || old.record.address != id.address
                || old.record.expires_ms <= now.saturating_add(3 * SKEW_MS)
                || !ns.owns(version)
            {
                return Err(Outcome::Error);
            }
            if old.version != version {
                return Err(Outcome::Conflict);
            }
            if (old.record.draining && !record.draining)
                || (expires != 0 && expires < old.record.expires_ms)
            {
                return Err(Outcome::Error);
            }
        } else {
            if expires == 0 {
                return Err(Outcome::Error);
            }
            if let Some(ns) = ns {
                if ns.members.contains_key(&record.node) || ns.removed.contains_key(&record.node) {
                    return Err(Outcome::Conflict);
                }
                if ns.count() >= MAX_NAMESPACE_NODES
                    || ns.members.values().any(|m| {
                        m.record.expires_ms.saturating_add(SKEW_MS) >= now
                            && (m.slot == id.slot || m.record.address == id.address)
                    })
                {
                    return Err(Outcome::Error);
                }
            } else if self.namespaces.len() >= MAX_NAMESPACES {
                return Err(Outcome::Error);
            }
            if self.total_nodes >= MAX_TOTAL_NODES {
                return Err(Outcome::Error);
            }
        }
        Ok(())
    }

    pub fn prepare(&self, id: &ClientId, cmd: &rpc::Command, now: u64) -> (Reply, Option<Change>) {
        match self.plan(id, cmd, now) {
            Ok(pair) => pair,
            Err(Outcome::Error) => (Reply::default(), None),
            Err(status) => (reply(now, status), None),
        }
    }

    fn plan(
        &self,
        id: &ClientId,
        cmd: &rpc::Command,
        now: u64,
    ) -> Result<(Reply, Option<Change>), Outcome> {
        if !self.accepts(id, now) {
            return Err(Outcome::Error);
        }
        let ns = self.namespaces.get(&id.namespace);
        let mut result = reply(now, Outcome::Ok);
        let next = ns.map_or(0, |ns| ns.revision).checked_add(1);
        let (domain, mutation) = match cmd.op.as_ref().ok_or(Outcome::Error)? {
            Op::Get(get) => {
                if !node_id(&get.node) {
                    return Err(Outcome::Error);
                }
                let m = ns
                    .and_then(|ns| ns.members.get(&get.node))
                    .ok_or(Outcome::Missing)?;
                if m.record.expires_ms.abs_diff(now) <= SKEW_MS {
                    return Err(Outcome::Error);
                }
                result.record = Some(m.record.clone());
                result.version = Some(m.version.clone());
                return Ok((result, None));
            }
            Op::List(_) => {
                if let Some(ns) = ns {
                    result.nodes = ns.members.keys().cloned().collect();
                }
                return Ok((result, None));
            }
            Op::Put(put) => {
                let record = put.record.as_ref().ok_or(Outcome::Error)?;
                self.check_put(ns, id, record, put.version.as_deref(), now)?;
                let sequence =
                    next.ok_or(Outcome::Error)? - ns.map_or(0, |ns| ns.removed.len() as u64);
                let domain = ns.map_or_else(nonce, |ns| ns.domain.clone());
                let version = format!("{}:{domain}:{sequence}", self.term);
                result.version = Some(version.clone());
                (
                    domain,
                    Mutation::Put {
                        record: record.clone(),
                        previous: put.version.clone(),
                        version,
                    },
                )
            }
            Op::Remove(r) => {
                let ns = ns.ok_or(Outcome::Error)?;
                ns.check_remove(id, &r.node, &r.version, now)?;
                (
                    ns.domain.clone(),
                    Mutation::Remove {
                        node: r.node.clone(),
                        version: r.version.clone(),
                    },
                )
            }
        };
        let revision = next.ok_or(Outcome::Error)?;
        Ok((
            result,
            Some(Change {
                term: self.term.clone(),
                now_ms: now,
                id: id.clone(),
                domain,
                revision,
                mutation,
            }),
        ))
    }

    pub fn apply(&mut self, change: &Change) -> bool {
        let now = change.now_ms;
        let id = &change.id;
        if change.term != self.term || !self.accepts(id, now) {
            return false;
        }
        let ns = self.namespaces.get(&id.namespace);
        if ns.map_or(0, |ns| ns.revision).checked_add(1) != Some(change.revision) {
            return false;
        }
        if let Some(ns) = ns {
            if change.domain != ns.domain {
                return false;
            }
        } else if !node_id(&change.domain)
            || self
                .namespaces
                .values()
                .any(|ns| ns.domain == change.domain)
        {
            return false;
        }
        // Recheck at the leader's original validation time. All fallible checks
        // precede publishing either the delta or the clock high-water mark.
        match &change.mutation {
            Mutation::Put {
                record,
                previous,
                version,
            } => {
                let sequence = ns.map_or(0, Namespace::sequence) + 1;
                if parse_version(version, &change.domain) != Some((self.term.as_str(), sequence))
                    || self
                        .check_put(ns, id, record, previous.as_deref(), now)
                        .is_err()
                {
                    return false;
                }
                if previous.is_some() {
                    let ns = self
                        .namespaces
                        .get_mut(&id.namespace)
                        .expect("validated namespace");
                    let old = ns.members.get_mut(&record.node).expect("validated member");
                    old.record.expires_ms = record.expires_ms;
                    old.record.draining = record.draining;
                    old.version.clone_from(version);
                    ns.revision = change.revision;
                } else {
                    let ns = self
                        .namespaces
                        .entry(id.namespace.clone())
                        .or_insert_with(|| Namespace {
                            domain: change.domain.clone(),
                            revision: 0,
                            members: BTreeMap::new(),
                            removed: BTreeMap::new(),
                        });
                    let member = Member {
                        slot: id.slot.clone(),
                        record: record.clone(),
                        version: version.clone(),
                    };
                    ns.members.insert(record.node.clone(), member);
                    self.total_nodes += 1;
                    ns.revision = change.revision;
                }
            }
            Mutation::Remove { node, version } => {
                let Some(ns) = self.namespaces.get_mut(&id.namespace) else {
                    return false;
                };
                if ns.check_remove(id, node, version, now).is_err() {
                    return false;
                }
                let (node, old) = ns.members.remove_entry(node).expect("validated member");
                ns.removed.insert(node, old.version);
                ns.revision = change.revision;
            }
        }
        self.last_ms = now;
        true
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    term: String,
    last_ms: u64,
    #[serde(deserialize_with = "unique_map")]
    namespaces: BTreeMap<String, Namespace>,
}

impl TryFrom<Snapshot> for Registry {
    type Error = &'static str;

    fn try_from(image: Snapshot) -> Result<Self, Self::Error> {
        let Snapshot {
            term,
            last_ms,
            namespaces,
        } = image;
        if !name(&term) || namespaces.len() > MAX_NAMESPACES {
            return Err("invalid registry snapshot");
        }
        let mut total_nodes = 0;
        let mut domains = HashSet::new();
        for (key, ns) in &namespaces {
            total_nodes += ns.count();
            if !name(key)
                || !node_id(&ns.domain)
                || !domains.insert(&ns.domain)
                || ns.members.is_empty()
                || ns.count() > MAX_NAMESPACE_NODES
                || total_nodes > MAX_TOTAL_NODES
                || ns.revision <= ns.removed.len() as u64
            {
                return Err("invalid namespace");
            }
            let mut slots = HashSet::new();
            let mut addresses = HashSet::new();
            let mut sequences = HashSet::new();
            for (node, m) in &ns.members {
                let r = &m.record;
                // Historical leases may be dead or explicitly released; only a
                // deadline beyond the last possible grant is inconsistent.
                if !name(&m.slot)
                    || !endpoint(&r.address)
                    || node != &r.node
                    || ns.removed.contains_key(node)
                    || (r.expires_ms == 0 && !r.draining)
                    || r.expires_ms > last_ms.saturating_add(TTL_MS + SKEW_MS)
                    || (r.expires_ms.saturating_add(SKEW_MS) >= last_ms
                        && (!slots.insert(&m.slot) || !addresses.insert(&r.address)))
                {
                    return Err("invalid member");
                }
            }
            for (node, version) in ns
                .members
                .iter()
                .map(|(node, m)| (node, &m.version))
                .chain(&ns.removed)
            {
                let (_, sequence) =
                    parse_version(version, &ns.domain).ok_or("invalid CAS version")?;
                if !node_id(node) || sequence > ns.sequence() || !sequences.insert(sequence) {
                    return Err("invalid node or sequence");
                }
            }
            if !sequences.contains(&ns.sequence()) {
                return Err("missing latest CAS version");
            }
        }
        Ok(Self {
            term,
            last_ms,
            namespaces,
            total_nodes,
        })
    }
}

// A duplicate JSON key must not silently discard a grant in a full transfer.
fn unique_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Unique<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> de::Visitor<'de> for Unique<V> {
        type Value = BTreeMap<String, V>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a map with unique keys")
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
            let mut output = BTreeMap::new();
            while let Some((k, v)) = input.next_entry()? {
                if output.insert(k, v).is_some() {
                    return Err(de::Error::custom("duplicate registry key"));
                }
            }
            Ok(output)
        }
    }
    deserializer.deserialize_map(Unique(std::marker::PhantomData))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpc::{Command, Empty, Get, Put, Remove};
    use serde_json::{from_slice, from_value, to_value, to_vec};

    const NOW: u64 = 1_800_000_000_123;
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn owner() -> ClientId {
        ClientId {
            namespace: "west".into(),
            slot: "one".into(),
            address: "worker-1.pool:7101".into(),
        }
    }

    fn peer() -> ClientId {
        ClientId {
            slot: "two".into(),
            address: "[2001:db8::2]:7102".into(),
            ..owner()
        }
    }

    fn record(id: &ClientId, node: &str, now: u64) -> Record {
        Record {
            node: node.into(),
            address: id.address.clone(),
            instance: u64::MAX,
            draining: false,
            expires_ms: now + TTL_MS,
        }
    }

    fn put(r: Record, previous: Option<&str>) -> Command {
        Command {
            op: Some(Op::Put(Put {
                record: Some(r),
                version: previous.map(str::to_owned),
            })),
        }
    }

    fn get(node: &str) -> Command {
        Command {
            op: Some(Op::Get(Get { node: node.into() })),
        }
    }

    fn remove(node: &str, version: &str) -> Command {
        Command {
            op: Some(Op::Remove(Remove {
                node: node.into(),
                version: version.into(),
            })),
        }
    }

    fn list() -> Command {
        Command {
            op: Some(Op::List(Empty {})),
        }
    }

    fn execute(reg: &mut Registry, id: &ClientId, cmd: &Command, now: u64) -> Reply {
        assert!(reg.advance(now));
        let (reply, change) = reg.prepare(id, cmd, now);
        if let Some(change) = change {
            assert!(reg.apply(&change));
        }
        reply
    }

    fn rejected(reg: &Registry, id: &ClientId, cmd: &Command, now: u64, expected: Outcome) {
        let (reply, change) = reg.prepare(id, cmd, now);
        assert_eq!(reply.status, expected as i32);
        assert!(change.is_none());
    }

    fn restored(reg: &Registry) -> Registry {
        from_slice(&to_vec(reg).unwrap()).unwrap()
    }

    #[test]
    fn startup_and_requests_reject_invalid_client_bindings() {
        let reg = Registry::new("first".into());
        for address in [
            "",
            ":7101",
            "a:0",
            "a:01",
            "a:65536",
            "host:+80",
            "a..b:80",
            "https://a:80",
            "::1:80",
        ] {
            let id = ClientId {
                address: address.into(),
                ..owner()
            };
            assert!(!valid_client(&id));
            rejected(&reg, &id, &list(), NOW, Outcome::Error);
        }
        for address in [
            "127.0.0.1:7101",
            "10.0.0.8:65535",
            "worker-0.svc:80",
            "[::1]:1",
        ] {
            assert!(valid_client(&ClientId {
                address: address.into(),
                ..owner()
            }));
        }
        assert!(!valid_client(&ClientId {
            namespace: String::new(),
            ..owner()
        }));
        assert!(!valid_client(&ClientId {
            slot: "x".repeat(129),
            ..owner()
        }));
    }

    #[test]
    fn namespace_slot_address_and_process_are_bound_independently() {
        let mut reg = Registry::new("first".into());
        let id = owner();
        let other = ClientId {
            namespace: "east".into(),
            ..owner()
        };
        let r = record(&id, A, NOW);
        let v = execute(&mut reg, &id, &put(r.clone(), None), NOW)
            .version
            .unwrap();
        assert_eq!(
            execute(&mut reg, &peer(), &get(A), NOW).record,
            Some(r.clone())
        );
        let missing = execute(&mut reg, &other, &get(A), NOW);
        assert_eq!(missing.status, Outcome::Missing as i32);
        assert_eq!(missing.clock_ms, NOW - 123);
        assert!(execute(&mut reg, &other, &list(), NOW).nodes.is_empty());
        let foreign = execute(&mut reg, &other, &put(r.clone(), None), NOW)
            .version
            .unwrap();
        rejected(
            &reg,
            &id,
            &put(r.clone(), Some(&foreign)),
            NOW,
            Outcome::Error,
        );

        for impostor in [
            ClientId {
                slot: "two".into(),
                ..owner()
            },
            ClientId {
                address: "10.0.0.8:7101".into(),
                ..owner()
            },
        ] {
            rejected(
                &reg,
                &impostor,
                &put(record(&impostor, B, NOW), None),
                NOW,
                Outcome::Error,
            );
            rejected(
                &reg,
                &impostor,
                &put(record(&impostor, A, NOW), Some(&v)),
                NOW,
                Outcome::Error,
            );
        }
        rejected(
            &reg,
            &id,
            &put(record(&peer(), B, NOW), None),
            NOW,
            Outcome::Error,
        );
        rejected(
            &reg,
            &id,
            &put(
                Record {
                    instance: 0,
                    ..r.clone()
                },
                Some(&v),
            ),
            NOW,
            Outcome::Error,
        );
        assert_eq!(execute(&mut reg, &id, &get(A), NOW).record, Some(r));
    }

    #[test]
    fn racing_renewals_and_malformed_deltas_are_atomic_across_promotion() {
        let mut leader = Registry::new("first".into());
        let mut mirror = restored(&leader);
        let id = owner();
        let (created, delta) = leader.prepare(&id, &put(record(&id, A, NOW), None), NOW);
        let delta = delta.unwrap();
        let first = created.version.unwrap();
        rejected(&leader, &id, &get(A), NOW, Outcome::Missing);
        assert!(mirror.apply(&from_slice(&to_vec(&delta).unwrap()).unwrap()));
        assert!(leader.apply(&delta));
        assert!(!mirror.apply(&delta));

        let later = NOW + 3000;
        let renewal = put(record(&id, A, later), Some(&first));
        let (_, race) = leader.prepare(&id, &renewal, later);
        let draining = Record {
            draining: true,
            ..record(&id, A, later)
        };
        let (reply, delta) = leader.prepare(&id, &put(draining.clone(), Some(&first)), later);
        let delta = delta.unwrap();
        let before = to_vec(&mirror).unwrap();
        for (path, value) in [
            ("/domain", A),
            ("/id/address", "10.0.0.8:7101"),
            ("/mutation/Put/version", &first),
            ("/mutation/Put/record/node", B),
        ] {
            let mut bad = to_value(&delta).unwrap();
            *bad.pointer_mut(path).unwrap() = value.into();
            assert!(!mirror.apply(&from_value(bad).unwrap()));
            assert_eq!(to_vec(&mirror).unwrap(), before);
        }
        assert!(mirror.apply(&delta));
        assert!(leader.apply(&delta));
        assert!(!leader.apply(&race.unwrap()));
        assert_eq!(to_vec(&leader).unwrap(), to_vec(&mirror).unwrap());
        let v = reply.version.unwrap();
        mirror.reterm("second".into());
        assert_eq!(
            execute(&mut mirror, &id, &get(A), later).version.as_deref(),
            Some(v.as_str())
        );
        rejected(&mirror, &id, &renewal, later, Outcome::Conflict);
        rejected(
            &mirror,
            &id,
            &put(record(&id, A, later), Some(&v)),
            later,
            Outcome::Error,
        );
        let cmd = put(draining, Some(&v));
        let (_, stale) = leader.prepare(&id, &cmd, later);
        assert!(!mirror.apply(&stale.unwrap()));
        let updated = execute(&mut mirror, &id, &cmd, later).version.unwrap();
        assert_ne!(updated, v);
        assert_eq!(
            restored(&mirror).prepare(&id, &get(A), later).0.version,
            Some(updated)
        );
    }

    #[test]
    fn skew_boundaries_clock_rollback_and_expiry_never_revive_a_writer() {
        let mut reg = Registry::new("first".into());
        let id = owner();
        let expires = NOW + TTL_MS;
        for bad in [expires - SKEW_MS - 1, expires + SKEW_MS + 1, 0, u64::MAX] {
            let cmd = put(
                Record {
                    expires_ms: bad,
                    ..record(&id, A, NOW)
                },
                None,
            );
            rejected(&reg, &id, &cmd, NOW, Outcome::Error);
        }
        let v = execute(&mut reg, &id, &put(record(&id, A, NOW), None), NOW)
            .version
            .unwrap();
        let t = expires - 3 * SKEW_MS;
        rejected(
            &reg,
            &id,
            &put(record(&id, A, t), Some(&v)),
            t,
            Outcome::Error,
        );
        for t in [expires - SKEW_MS, expires, expires + SKEW_MS] {
            rejected(&reg, &id, &get(A), t, Outcome::Error);
            rejected(&reg, &id, &put(record(&id, B, t), None), t, Outcome::Error);
        }
        let dead = expires + SKEW_MS + 1;
        assert_eq!(
            execute(&mut reg, &id, &get(A), dead)
                .record
                .unwrap()
                .expires_ms,
            expires
        );
        let mut reg = restored(&reg);
        assert!(!reg.advance(NOW));
        assert_eq!(reg.last_ms(), dead);
        rejected(&reg, &id, &get(A), NOW, Outcome::Error);
        rejected(
            &reg,
            &id,
            &put(record(&id, A, NOW), Some(&v)),
            NOW,
            Outcome::Error,
        );
        rejected(
            &reg,
            &id,
            &put(record(&id, A, dead), Some(&v)),
            dead,
            Outcome::Error,
        );
        rejected(
            &reg,
            &id,
            &put(record(&id, A, dead), None),
            dead,
            Outcome::Conflict,
        );
        assert!(
            execute(&mut reg, &id, &put(record(&id, B, dead), None), dead)
                .version
                .is_some()
        );
        assert_eq!(
            execute(&mut restored(&reg), &id, &list(), dead).nodes,
            [A, B]
        );
    }

    #[test]
    fn alarm_records_survive_expiry_until_explicit_gc_by_a_live_peer() {
        let mut reg = Registry::new("first".into());
        let id = owner();
        let survivor = peer();
        let v = execute(&mut reg, &id, &put(record(&id, A, NOW), None), NOW)
            .version
            .unwrap();
        let collect = remove(A, &v);
        let threshold = NOW + TTL_MS + GC_MS;
        let b = execute(
            &mut reg,
            &survivor,
            &put(record(&survivor, B, threshold), None),
            threshold,
        )
        .version
        .unwrap();
        rejected(&reg, &survivor, &collect, threshold, Outcome::Error);
        let now = threshold + 1;
        rejected(&reg, &id, &collect, now, Outcome::Error);
        rejected(
            &reg,
            &ClientId {
                address: id.address.clone(),
                ..peer()
            },
            &collect,
            now,
            Outcome::Error,
        );
        rejected(&reg, &survivor, &remove(A, &b), now, Outcome::Conflict);
        assert_eq!(execute(&mut reg, &survivor, &list(), now).nodes, [A, B]);
        let mut mirror = restored(&reg);
        assert_eq!(
            execute(&mut mirror, &survivor, &get(A), now).record,
            Some(record(&id, A, NOW))
        );
        let (_, delta) = reg.prepare(&survivor, &collect, now);
        let delta = delta.unwrap();
        assert!(mirror.apply(&delta));
        assert!(reg.apply(&delta));
        assert_eq!(to_vec(&reg).unwrap(), to_vec(&mirror).unwrap());
        let mut promoted = restored(&mirror);
        promoted.reterm("second".into());
        rejected(&promoted, &survivor, &collect, now, Outcome::Missing);
        rejected(
            &promoted,
            &id,
            &put(record(&id, A, now), None),
            now,
            Outcome::Conflict,
        );
        assert_eq!(execute(&mut promoted, &id, &list(), now).nodes, [B]);
        let renewed = execute(
            &mut promoted,
            &survivor,
            &put(record(&survivor, B, now), Some(&b)),
            now,
        );
        assert_eq!(renewed.status, Outcome::Ok as i32);
        assert_eq!(
            restored(&promoted)
                .prepare(&survivor, &get(B), now)
                .0
                .version,
            renewed.version
        );
    }

    #[test]
    fn releases_are_terminal_and_bad_barriers_are_not_restored() {
        let mut reg = Registry::new("first".into());
        let id = owner();
        let v = execute(&mut reg, &id, &put(record(&id, A, NOW), None), NOW)
            .version
            .unwrap();
        let released = Record {
            draining: true,
            expires_ms: 0,
            ..record(&id, A, NOW)
        };
        let release = execute(&mut reg, &id, &put(released.clone(), Some(&v)), NOW)
            .version
            .unwrap();
        let mut reg = restored(&reg);
        assert_eq!(execute(&mut reg, &id, &get(A), NOW).record, Some(released));
        rejected(
            &reg,
            &id,
            &put(record(&id, A, NOW), Some(&release)),
            NOW,
            Outcome::Error,
        );
        execute(&mut reg, &peer(), &put(record(&peer(), B, NOW), None), NOW);
        let mut bad = to_value(&reg).unwrap();
        bad["namespaces"]["west"]["members"][A]["record"]["draining"] = false.into();
        assert!(from_value::<Registry>(bad).is_err());
        let mut bad = to_value(&reg).unwrap();
        bad["last_ms"] = (NOW - TTL_MS).into();
        assert!(from_value::<Registry>(bad).is_err());
        assert_eq!(
            execute(&mut reg, &peer(), &remove(A, &release), NOW).status,
            Outcome::Ok as i32
        );
        let mut bad = to_value(&reg).unwrap();
        bad["namespaces"]["west"]["removed"][A] = "foreign:bad:1".into();
        assert!(from_value::<Registry>(bad).is_err());
    }

    #[test]
    fn admission_limits_preserve_existing_leases_and_dead_records() {
        let mut reg = Registry::new("first".into());
        let id = owner();
        for n in 0..MAX_NAMESPACE_NODES {
            let now = NOW + n as u64 * (TTL_MS + SKEW_MS + 1);
            let cmd = put(record(&id, &format!("{n:032x}"), now), None);
            assert_eq!(execute(&mut reg, &id, &cmd, now).status, Outcome::Ok as i32);
        }
        let mut reg = restored(&reg);
        let now = reg.last_ms();
        rejected(
            &reg,
            &peer(),
            &put(record(&peer(), B, now), None),
            now,
            Outcome::Error,
        );
        let node = format!("{:032x}", MAX_NAMESPACE_NODES - 1);
        let v = execute(&mut reg, &id, &get(&node), now).version.unwrap();
        let renewed = execute(&mut reg, &id, &put(record(&id, &node, now), Some(&v)), now);
        assert_eq!(renewed.status, Outcome::Ok as i32);
        assert_eq!(
            execute(&mut reg, &id, &list(), now).nodes.len(),
            MAX_NAMESPACE_NODES
        );
    }
}
