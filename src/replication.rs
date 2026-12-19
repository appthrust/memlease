//! Serialized by the service across commands, peer exchanges and promotion.

use crate::membership::{Change, Registry};
use crate::{Authority, ClientId, Peer, Role, nonce, now_ms, rpc};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const PROBE: Duration = Duration::from_millis(500);
const RETRY: Duration = Duration::from_secs(1);

// Even consecutive probes at the same index and clock must have distinct replies.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame<T> {
    id: String,
    v1: T,
}

fn encode<T: Serialize>(frame: &Frame<T>) -> Result<Vec<u8>> {
    let data = serde_json::to_vec(frame)?;
    ensure!(data.len() <= MAX_FRAME, "mirror frame too large");
    Ok(data)
}

fn decode<T: DeserializeOwned>(data: &[u8]) -> Result<Frame<T>> {
    ensure!(data.len() <= MAX_FRAME, "mirror frame too large");
    Ok(serde_json::from_slice(data)?)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stream {
    source: String,
    target: String,
    token: String,
}

impl Stream {
    fn marked(&self, marker: &str) -> bool {
        marker.split_once('/') == Some((&self.target, &self.token))
    }
}

// Outbound snapshots and changes borrow the live registry and staged change.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Request<S, R, D> {
    Hello {
        source: String,
    },
    Copy {
        stream: S,
        index: u64,
        entry: Entry<R, D>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Entry<R, D> {
    Snapshot(R),
    Delta(D),
    Ping(u64),
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Receipt {
    Hello,
    Snapshot,
    Delta,
    Ping(u64),
}

impl<R, D> Entry<R, D> {
    fn receipt(&self) -> Receipt {
        match self {
            Self::Snapshot(_) => Receipt::Snapshot,
            Self::Delta(_) => Receipt::Delta,
            Self::Ping(now) => Receipt::Ping(*now),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    stream: Stream,
    index: u64,
    receipt: Receipt,
}

type Incoming = Request<Stream, Registry, Change>;

enum Mode {
    // Discovery must not destroy the installed image if its reply is lost.
    Standby {
        image: Option<Stream>,
        offer: Option<Stream>,
    },
    Cold,
    Solo,
    Mirroring {
        stream: Stream,
        arming: Option<u64>,
    },
    Blocked(u64),
}

pub struct Replicated {
    authority: Arc<dyn Authority>,
    peer: Arc<dyn Peer>,
    registry: Registry,
    mode: Mode,
    index: u64,
    mirrored_ms: u64,
    next_probe: Instant,
}

impl Replicated {
    pub fn new(authority: Arc<dyn Authority>, peer: Arc<dyn Peer>) -> Self {
        Self {
            registry: Registry::new(authority.view().holder),
            authority,
            peer,
            mode: Mode::Standby {
                image: None,
                offer: None,
            },
            index: 0,
            mirrored_ms: 0,
            next_probe: Instant::now(),
        }
    }

    pub fn health(&self) -> rpc::Health {
        let view = self.authority.view();
        let role = match view.role {
            Role::Standby => "standby",
            Role::Acquired { .. } => "acquired",
            Role::Quarantine => "quarantine",
            Role::Leader => "leader",
            Role::Fenced => "fenced",
        };
        let mode = match self.mode {
            _ if view.role == Role::Fenced => "blocked",
            Mode::Standby { .. } => "standby",
            Mode::Cold => "cold",
            Mode::Solo => "solo",
            Mode::Mirroring {
                arming: Some(_), ..
            } => "arming",
            Mode::Mirroring { arming: None, .. } => "sync",
            Mode::Blocked(_) => "blocked",
        };
        rpc::Health {
            role: role.into(),
            mode: mode.into(),
            hot: view.hot && view.role == Role::Leader,
            index: self.index,
            ..Default::default()
        }
    }

    fn disarm(&mut self) {
        // An earlier arm may still be in flight. Require a later confirmed CAS,
        // even if the most recent observation already had an empty marker.
        self.mode = Mode::Blocked(self.authority.set_mirror(String::new()));
    }

    fn authorized(&mut self) -> bool {
        let view = self.authority.view();
        if view.role != Role::Leader || self.registry.term() != view.holder {
            return false;
        }
        match &mut self.mode {
            Mode::Standby { .. } => return false,
            Mode::Blocked(barrier) => {
                if !view.mirror.is_empty() || view.serial <= *barrier {
                    return false;
                }
                self.mode = Mode::Solo;
                self.next_probe = Instant::now() + RETRY;
                return true;
            }
            Mode::Cold | Mode::Solo if view.mirror.is_empty() => {
                self.mode = Mode::Solo;
                return true;
            }
            Mode::Mirroring { stream, arming } => {
                if stream.marked(&view.mirror) {
                    if arming.is_some_and(|barrier| view.serial > barrier) {
                        *arming = None;
                    }
                    return true;
                }
                if arming.is_some() && view.mirror.is_empty() {
                    return true;
                }
            }
            Mode::Cold | Mode::Solo => {}
        }
        self.disarm();
        false
    }

    pub async fn tick(&mut self) {
        if let Mode::Standby { image, .. } = &self.mode {
            let view = self.authority.view();
            if let Role::Acquired { previous, marker } = view.role {
                // Only the predecessor of the winning acquisition CAS is proof.
                let hot = view.mirror.is_empty()
                    && image.as_ref().is_some_and(|stream| {
                        stream.source == previous
                            && stream.target == view.holder
                            && stream.marked(&marker)
                    });
                self.mode = if hot {
                    self.registry.reterm(view.holder);
                    Mode::Solo
                } else {
                    self.registry = Registry::new(view.holder);
                    Mode::Cold
                };
                self.authority.finish_promotion(hot);
            }
            return;
        }
        // A cold image cannot prove absence of earlier grants until quarantine ends.
        if !self.authorized() || Instant::now() < self.next_probe {
            return;
        }
        if matches!(self.mode, Mode::Solo) {
            if let Ok(stream) = self.snapshot().await {
                let marker = format!("{}/{}", stream.target, stream.token);
                self.mode = Mode::Mirroring {
                    stream,
                    arming: Some(self.authority.set_mirror(marker)),
                };
                self.copied();
            } else {
                // No arm was requested, so a lost snapshot ACK leaves us solo.
                self.next_probe = Instant::now() + RETRY;
            }
        } else {
            self.replicate(Entry::Ping(self.registry.last_ms())).await;
        }
    }

    async fn exchange(&self, request: Request<&Stream, &Registry, &Change>) -> Result<Ack> {
        let frame = Frame {
            id: nonce(),
            v1: request,
        };
        let data = self.peer.exchange(encode(&frame)?).await?;
        let reply = decode(&data)?;
        ensure!(reply.id == frame.id, "stale mirror response");
        Ok(reply.v1)
    }

    async fn copy(&self, stream: &Stream, entry: Entry<&Registry, &Change>) -> Result<()> {
        let receipt = entry.receipt();
        let ack = self
            .exchange(Request::Copy {
                stream,
                index: self.index,
                entry,
            })
            .await?;
        ensure!(
            ack.stream == *stream && ack.index == self.index && ack.receipt == receipt,
            "mismatched mirror acknowledgement"
        );
        Ok(())
    }

    async fn snapshot(&mut self) -> Result<Stream> {
        let ack = self
            .exchange(Request::Hello {
                source: self.registry.term().into(),
            })
            .await?;
        let stream = ack.stream;
        ensure!(
            ack.receipt == Receipt::Hello
                && stream.source == self.registry.term()
                && stream.target != stream.source
                && !stream.target.is_empty()
                && !stream.target.contains('/')
                && stream.token.len() == 32
                && stream.token.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid mirror offer"
        );
        ensure!(self.authorized(), "authority lost during discovery");
        self.index = self
            .index
            .max(ack.index)
            .checked_add(1)
            .context("mirror index exhausted")?;
        self.copy(&stream, Entry::Snapshot(&self.registry)).await?;
        ensure!(self.authorized(), "authority lost during snapshot");
        Ok(stream)
    }

    fn copied(&mut self) {
        self.mirrored_ms = self.registry.last_ms();
        self.next_probe = Instant::now() + PROBE;
    }

    async fn replicate(&mut self, entry: Entry<&Registry, &Change>) -> bool {
        let Mode::Mirroring { stream, .. } = &self.mode else {
            return matches!(self.mode, Mode::Solo);
        };
        if self.copy(stream, entry).await.is_err() {
            self.disarm();
            return false;
        }
        self.copied();
        true
    }

    pub async fn execute(&mut self, id: &ClientId, cmd: &rpc::Command) -> Option<rpc::Reply> {
        self.execute_at(id, cmd, now_ms()).await
    }

    async fn execute_at(
        &mut self,
        id: &ClientId,
        cmd: &rpc::Command,
        now: u64,
    ) -> Option<rpc::Reply> {
        // Only this refusal is safe for a transport to retry on the other endpoint.
        if !self.authorized() {
            return None;
        }
        if !self.registry.advance(now) {
            return Some(rpc::Reply::default());
        }
        let (reply, change) = self.registry.prepare(id, cmd, now);
        if let Some(change) = change {
            let Some(index) = self.index.checked_add(1) else {
                return Some(rpc::Reply::default());
            };
            self.index = index;
            // Even while the arm CAS is pending, publish only after this stream ACKs.
            if !self.replicate(Entry::Delta(&change)).await {
                return Some(rpc::Reply::default());
            }
            if !self.registry.apply(&change) {
                self.disarm();
                return Some(rpc::Reply::default());
            }
        } else if reply.status != rpc::Outcome::Error as i32
            && matches!(self.mode, Mode::Mirroring { .. })
            && now > self.mirrored_ms
            && !self.replicate(Entry::Ping(now)).await
        {
            // Even a read may have observed a dead writer. Never let the successor
            // answer from a clock earlier than that observation.
            return Some(rpc::Reply::default());
        }
        Some(if self.authorized() {
            reply
        } else {
            rpc::Reply::default()
        })
    }

    pub fn receive(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let Mode::Standby { image, offer } = &mut self.mode else {
            bail!("not a standby");
        };
        let view = self.authority.view();
        ensure!(
            view.role == Role::Standby && !view.observed.is_empty() && view.observed != view.holder,
            "no observed leader"
        );
        let Frame { id, v1 } = decode::<Incoming>(data)?;
        let ack = match v1 {
            Request::Hello { source } => {
                ensure!(source == view.observed, "unexpected mirror source");
                let stream = Stream {
                    source,
                    target: view.holder.clone(),
                    token: nonce(),
                };
                *offer = Some(stream.clone());
                Ack {
                    stream,
                    index: self.index,
                    receipt: Receipt::Hello,
                }
            }
            Request::Copy {
                stream,
                index,
                entry,
            } => {
                ensure!(
                    stream.source == view.observed && stream.target == view.holder,
                    "wrong mirror endpoints"
                );
                let receipt = entry.receipt();
                if !matches!(entry, Entry::Snapshot(_)) {
                    ensure!(image.as_ref() == Some(&stream), "unknown mirror stream");
                }
                match entry {
                    Entry::Snapshot(registry) => {
                        ensure!(
                            offer.as_ref() == Some(&stream) && index > self.index,
                            "stale snapshot offer"
                        );
                        ensure!(
                            registry.term() == stream.source
                                && (self.registry.term() != stream.source
                                    || registry.last_ms() >= self.registry.last_ms()),
                            "invalid snapshot term or clock"
                        );
                        *image = offer.take();
                        self.registry = registry;
                    }
                    Entry::Delta(change) => {
                        ensure!(
                            self.index.checked_add(1) == Some(index),
                            "out-of-order change"
                        );
                        ensure!(self.registry.apply(&change), "invalid mirror change");
                    }
                    Entry::Ping(now) => {
                        ensure!(
                            index == self.index && self.registry.advance(now),
                            "stale mirror probe"
                        );
                    }
                }
                // Any progress on the installed stream also invalidates pending offers.
                *offer = None;
                self.index = index;
                Ack {
                    stream,
                    index,
                    receipt,
                }
            }
        };
        let reply = encode(&Frame { id, v1: ack })?;
        let after = self.authority.view();
        ensure!(
            after.role == Role::Standby
                && after.holder == view.holder
                && after.observed == view.observed,
            "standby authority changed"
        );
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{View, rpc::command::Op};
    use std::sync::Mutex;

    const NOW: u64 = 1_800_000_000_000;

    struct Lease {
        view: View,
        wanted: String,
        issued: u64,
    }

    impl Lease {
        fn standby(holder: &str) -> Arc<Mutex<Self>> {
            Arc::new(Mutex::new(Self {
                view: View {
                    role: Role::Standby,
                    holder: holder.into(),
                    observed: "A".into(),
                    mirror: String::new(),
                    serial: 0,
                    hot: false,
                },
                wanted: String::new(),
                issued: 0,
            }))
        }

        fn acquire(&mut self, previous: &str, marker: String) {
            self.view.role = Role::Acquired {
                previous: previous.into(),
                marker,
            };
            self.confirm();
        }

        fn confirm(&mut self) {
            self.issued += 1;
            self.view.serial = self.issued;
            self.view.mirror.clone_from(&self.wanted);
        }
    }

    impl Authority for Mutex<Lease> {
        fn view(&self) -> View {
            self.lock().unwrap().view.clone()
        }

        fn set_mirror(&self, marker: String) -> u64 {
            let mut lease = self.lock().unwrap();
            lease.wanted = marker;
            lease.issued
        }

        fn finish_promotion(&self, hot: bool) {
            let mut lease = self.lock().unwrap();
            assert!(matches!(lease.view.role, Role::Acquired { .. }));
            lease.view.hot = hot;
            lease.view.role = if hot { Role::Leader } else { Role::Quarantine };
        }
    }

    enum Fault {
        LoseReply,
        Replay,
        Fence(Arc<Mutex<Lease>>),
    }

    #[derive(Default)]
    struct Link {
        receiver: Option<Replicated>,
        last: Vec<u8>,
        fault: Option<Fault>,
    }

    #[tonic::async_trait]
    impl Peer for Mutex<Link> {
        async fn exchange(&self, data: Vec<u8>) -> Result<Vec<u8>> {
            let mut link = self.lock().unwrap();
            let fault = link.fault.take();
            if matches!(fault, Some(Fault::Replay)) {
                return Ok(std::mem::take(&mut link.last));
            }
            let reply = link
                .receiver
                .as_mut()
                .context("peer offline")?
                .receive(&data)?;
            match fault {
                Some(Fault::LoseReply) => bail!("reply lost after application"),
                Some(Fault::Fence(lease)) => lease.lock().unwrap().view.role = Role::Fenced,
                _ => {}
            }
            link.last.clone_from(&reply);
            Ok(reply)
        }
    }

    struct Pair {
        a: Arc<Mutex<Lease>>,
        b: Arc<Mutex<Lease>>,
        active: Replicated,
        link: Arc<Mutex<Link>>,
    }

    impl Pair {
        async fn arming() -> Self {
            let a = Lease::standby("A");
            let b = Lease::standby("B");
            let standby = Replicated::new(b.clone(), Arc::new(Mutex::new(Link::default())));
            let link = Arc::new(Mutex::new(Link {
                receiver: Some(standby),
                ..Link::default()
            }));
            let mut active = Replicated::new(a.clone(), link.clone());
            a.lock().unwrap().acquire("", String::new());
            active.tick().await;
            active.tick().await;
            assert!(active.execute_at(&client(), &get(), NOW).await.is_none());
            assert!(link.lock().unwrap().last.is_empty());
            a.lock().unwrap().view.role = Role::Leader;
            active.tick().await;
            assert_eq!(active.health().mode, "arming");
            Self { a, b, active, link }
        }

        async fn takeover(&self, previous: &str, marker: String) -> Replicated {
            let mut standby = self.link.lock().unwrap().receiver.take().unwrap();
            self.b.lock().unwrap().acquire(previous, marker);
            standby.tick().await;
            standby
        }
    }

    fn client() -> ClientId {
        ClientId {
            namespace: "profile".into(),
            slot: "1".into(),
            address: "127.0.0.1:7101".into(),
        }
    }

    fn get() -> rpc::Command {
        rpc::Command {
            op: Some(Op::Get(rpc::Get {
                node: "a".repeat(32),
            })),
        }
    }

    fn put(version: Option<String>, draining: bool) -> rpc::Command {
        let record = rpc::Record {
            node: "a".repeat(32),
            instance: 7,
            address: client().address,
            draining,
            expires_ms: NOW + 20_000,
        };
        rpc::Command {
            op: Some(Op::Put(rpc::Put {
                record: Some(record),
                version,
            })),
        }
    }

    #[tokio::test]
    async fn hot_promotion_preserves_arming_grant_cas_and_read_clock() {
        let mut pair = Pair::arming().await;
        let grant = pair
            .active
            .execute_at(&client(), &put(None, false), NOW)
            .await
            .unwrap();
        let version = grant.version.unwrap();
        pair.a.lock().unwrap().confirm();
        let read = pair
            .active
            .execute_at(&client(), &get(), NOW + 10)
            .await
            .unwrap();
        assert_eq!(read.version.as_ref(), Some(&version));
        assert_eq!(pair.active.health().mode, "sync");
        let mut next = pair.takeover("A", pair.a.view().mirror).await;
        assert!(next.health().hot);
        assert_eq!(
            next.execute_at(&client(), &get(), NOW)
                .await
                .unwrap()
                .status,
            rpc::Outcome::Error as i32
        );
        assert_eq!(
            next.execute_at(&client(), &get(), NOW + 10).await.unwrap(),
            read
        );
        let renew = put(Some(version.clone()), false);
        let updated = next.execute_at(&client(), &renew, NOW + 10).await.unwrap();
        assert_ne!(updated.version.unwrap(), version);
        assert_eq!(
            next.execute_at(&client(), &renew, NOW + 10)
                .await
                .unwrap()
                .status,
            rpc::Outcome::Conflict as i32
        );
    }

    #[tokio::test]
    async fn lost_delta_blocks_until_later_empty_cas_then_replaces_uncertain_image() {
        let mut pair = Pair::arming().await;
        pair.a.lock().unwrap().confirm();
        let old_marker = pair.a.view().mirror;
        let version = pair
            .active
            .execute_at(&client(), &put(None, false), NOW)
            .await
            .unwrap()
            .version;
        assert!(version.is_some());
        pair.a.lock().unwrap().issued += 1; // A renewal has already sampled the old marker.
        pair.link.lock().unwrap().fault = Some(Fault::LoseReply);
        let drain = put(version.clone(), true);
        let result = pair
            .active
            .execute_at(&client(), &drain, NOW + 1)
            .await
            .unwrap();
        assert_eq!(result.status, rpc::Outcome::Error as i32);
        assert_eq!(pair.active.health().mode, "blocked");
        assert!(
            pair.active
                .execute_at(&client(), &get(), NOW + 2)
                .await
                .is_none()
        );
        {
            let mut a = pair.a.lock().unwrap();
            a.view.mirror.clear();
            a.view.serial = a.issued;
        }
        assert!(
            pair.active
                .execute_at(&client(), &get(), NOW + 2)
                .await
                .is_none()
        );
        pair.a.lock().unwrap().confirm();
        let solo = pair
            .active
            .execute_at(&client(), &get(), NOW + 2)
            .await
            .unwrap();
        assert_eq!(solo.version, version);
        assert!(!solo.record.as_ref().unwrap().draining);
        pair.active.next_probe = Instant::now();
        pair.active.tick().await;
        pair.a.lock().unwrap().confirm();
        let marker = pair.a.view().mirror;
        assert_ne!(marker, old_marker);
        let mut next = pair.takeover("A", marker).await;
        assert!(next.health().hot);
        assert_eq!(
            next.execute_at(&client(), &get(), NOW + 2).await.unwrap(),
            solo
        );
    }

    #[tokio::test]
    async fn stale_probe_ack_and_authority_loss_cannot_report_success() {
        let mut pair = Pair::arming().await;
        pair.a.lock().unwrap().confirm();
        pair.active.next_probe = Instant::now();
        pair.active.tick().await;
        pair.link.lock().unwrap().fault = Some(Fault::Replay);
        pair.active.next_probe = Instant::now();
        pair.active.tick().await;
        assert_eq!(pair.active.health().mode, "blocked");

        let mut pair = Pair::arming().await;
        pair.link.lock().unwrap().fault = Some(Fault::Fence(pair.a.clone()));
        let result = pair
            .active
            .execute_at(&client(), &put(None, false), NOW)
            .await
            .unwrap();
        assert_eq!(result.status, rpc::Outcome::Error as i32);
        assert!(
            pair.active
                .execute_at(&client(), &get(), NOW)
                .await
                .is_none()
        );
    }

    fn send(receiver: &mut Replicated, v1: Incoming) -> Result<Ack> {
        let packet = encode(&Frame { id: nonce(), v1 })?;
        Ok(decode(&receiver.receive(&packet)?)?.v1)
    }

    #[tokio::test]
    async fn superseded_offers_and_stale_streams_cannot_replace_the_installed_image() {
        let mut pair = Pair::arming().await;
        pair.a.lock().unwrap().confirm();
        let grant = pair
            .active
            .execute_at(&client(), &put(None, false), NOW)
            .await
            .unwrap();
        {
            let mut link = pair.link.lock().unwrap();
            let receiver = link.receiver.as_mut().unwrap();
            let hello = || Request::Hello { source: "A".into() };
            let stale = send(receiver, hello()).unwrap();
            let newer = send(receiver, hello()).unwrap();
            let snapshot = |stream, now| {
                let mut registry = Registry::new("A".into());
                assert!(registry.advance(now));
                Request::Copy {
                    stream,
                    index: stale.index + 1,
                    entry: Entry::Snapshot(registry),
                }
            };
            assert!(send(receiver, snapshot(stale.stream, NOW)).is_err());
            assert!(send(receiver, snapshot(newer.stream, NOW - 1)).is_err());
            let Mode::Standby {
                image: Some(stream),
                ..
            } = &receiver.mode
            else {
                panic!()
            };
            let stream = stream.clone();
            for wrong in [
                Stream {
                    source: "old".into(),
                    ..stream.clone()
                },
                Stream {
                    target: "restarted".into(),
                    ..stream.clone()
                },
                Stream {
                    token: nonce(),
                    ..stream
                },
            ] {
                let ping = Request::Copy {
                    stream: wrong,
                    index: stale.index,
                    entry: Entry::Ping(NOW + 1),
                };
                assert!(send(receiver, ping).is_err());
            }
        }
        let mut next = pair.takeover("A", pair.a.view().mirror).await;
        assert!(next.health().hot);
        let read = next.execute_at(&client(), &get(), NOW).await.unwrap();
        assert_eq!(read.version, grant.version);
    }

    #[tokio::test]
    async fn cold_takeover_discards_unproven_state_and_cannot_arm_in_quarantine() {
        for wrong_holder in [true, false] {
            let mut pair = Pair::arming().await;
            pair.a.lock().unwrap().confirm();
            let grant = pair
                .active
                .execute_at(&client(), &put(None, false), NOW)
                .await
                .unwrap();
            assert!(grant.version.is_some());
            let (previous, marker) = if wrong_holder {
                ("other", pair.a.view().mirror)
            } else {
                ("A", format!("B/{}", nonce()))
            };
            let mut next = pair.takeover(previous, marker).await;
            next.tick().await;
            assert_eq!(next.health().role, "quarantine");
            assert!(!next.health().hot);
            assert!(next.execute_at(&client(), &get(), NOW).await.is_none());
            pair.b.lock().unwrap().view.role = Role::Leader;
            let read = next
                .execute_at(&client(), &get(), NOW + 26_000)
                .await
                .unwrap();
            assert_eq!(read.status, rpc::Outcome::Missing as i32);
        }
    }
}
