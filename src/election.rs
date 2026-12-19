//! One pre-created Lease, one writer task, at most one term per process.

use crate::{Authority, ElectionConfig, Role, View, nonce};
use anyhow::{Context, ensure};
use chrono::{DateTime, SecondsFormat, Utc};
use reqwest::{Certificate, Client, StatusCode, Url, header};
use rustix::time::{ClockId, clock_gettime};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const API_VERSION: &str = "coordination.k8s.io/v1";
const MIRROR: &str = "memlease.io/mirror";
const LEASE: Duration = Duration::from_secs(3);
const CADENCE: Duration = Duration::from_millis(500);
const AUTHORITY: Duration = Duration::from_secs(2);
const QUARANTINE: Duration = Duration::from_secs(26);
const MAX_SKEW: Duration = Duration::from_secs(2);
const TIMEOUT: Duration = Duration::from_secs(1);
const REPLY_LIMIT: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Fenced,
    Stale,
    InvalidLease,
    Credential,
    Transport,
    Rejected(StatusCode),
}

type Result<T, E = Failure> = std::result::Result<T, E>;

fn boot() -> Duration {
    // CLOCK_BOOTTIME advances during suspend; Tokio timers alone do not.
    clock_gettime(ClockId::Boottime)
        .try_into()
        .expect("negative boot clock")
}

#[derive(Clone, Copy)]
struct Now {
    wall: SystemTime,
    boot: Duration,
}

impl Now {
    fn read() -> Self {
        Self {
            wall: SystemTime::now(),
            boot: boot(),
        }
    }
}

#[derive(Clone, Copy)]
struct Sample {
    started: Duration,
    received: Duration,
    date: SystemTime,
}

impl Sample {
    fn clock_ok(self, now: Now) -> bool {
        // Date is truncated to a whole second and was sampled somewhere in
        // [started, received]. Check the two extremes, including on every RPC.
        self.started <= self.received
            && self.received <= now.boot
            && now.wall + MAX_SKEW >= self.date + Duration::from_secs(1) + (now.boot - self.started)
            && now.wall <= self.date + (now.boot - self.received) + MAX_SKEW
    }

    fn fresh(self, now: Now, cutoff: Duration) -> bool {
        now.boot < cutoff && now.boot < self.started + TIMEOUT && self.clock_ok(now)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Lease {
    api_version: String,
    kind: String,
    metadata: Metadata,
    spec: Spec,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Metadata {
    namespace: String,
    name: String,
    uid: String,
    resource_version: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    annotations: BTreeMap<String, String>,
    #[serde(flatten)]
    other: serde_json::Map<String, serde_json::Value>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spec {
    #[serde(default)]
    holder_identity: String,
    lease_duration_seconds: u64,
    acquire_time: Option<String>,
    renew_time: Option<String>,
    lease_transitions: Option<i32>,
}

impl Lease {
    fn valid(&self, pin: &ElectionConfig) -> bool {
        let m = &self.metadata;
        let s = &self.spec;
        let transitions = s.lease_transitions.unwrap_or_default();
        self.api_version == API_VERSION && self.kind == "Lease"
            && m.name == pin.name && m.namespace == pin.namespace && m.uid == pin.uid
            && m.other.get("deletionTimestamp").is_none_or(serde_json::Value::is_null)
            && !matches!(m.resource_version.as_str(), "" | "0")
            && s.lease_duration_seconds == LEASE.as_secs() && transitions >= 0
            // Only the never-held, pre-created object can be taken immediately.
            && (!s.holder_identity.is_empty()
                || (transitions == 0 && s.acquire_time.is_none() && s.renew_time.is_none()))
    }

    fn marker(&self) -> &str {
        self.metadata
            .annotations
            .get(MIRROR)
            .map_or("", String::as_str)
    }
}

struct Observation {
    lease: Lease,
    sample: Sample,
}

struct Write {
    lease: Lease,
    base: Sample,
    previous: Spec,
    previous_marker: String,
    serial: u64,
}

impl Write {
    fn confirms(&self, current: &Lease) -> bool {
        current.metadata.resource_version != self.lease.metadata.resource_version
            && current.spec == self.lease.spec
            && current.marker() == self.lease.marker()
    }

    fn can_retry_from(&self, current: &Lease) -> bool {
        if current.metadata.resource_version == self.lease.metadata.resource_version {
            current.spec == self.previous && current.marker() == self.previous_marker
        } else {
            self.confirms(current)
        }
    }
}

fn target(marker: &str) -> Option<&str> {
    let (holder, stream) = marker.split_once('/')?;
    (!holder.is_empty() && !stream.is_empty() && !stream.contains('/')).then_some(holder)
}

struct State {
    view: View,
    grant: Option<Sample>,
    cold_until: Duration,
    wanted: String,
    issued: u64,
    observed_version: String,
    since: Duration,
}

impl State {
    fn new(holder: String) -> Self {
        Self {
            view: View {
                role: Role::Standby,
                holder,
                observed: String::new(),
                mirror: String::new(),
                serial: 0,
                hot: false,
            },
            grant: None,
            cold_until: Duration::ZERO,
            wanted: String::new(),
            issued: 0,
            observed_version: String::new(),
            since: Duration::ZERO,
        }
    }

    fn fence(&mut self) {
        self.view.role = Role::Fenced;
        self.view.hot = false;
    }

    fn refresh(&mut self, now: Now) {
        if let Some(grant) = self.grant {
            if now.boot >= grant.started + AUTHORITY || !grant.clock_ok(now) {
                self.fence();
            } else if self.view.role == Role::Quarantine && now.boot >= self.cold_until {
                self.view.role = Role::Leader;
            }
        }
    }

    fn eligible(&mut self, current: &Observation, now: Now) -> Result<bool> {
        let lease = &current.lease;
        if self.view.role != Role::Standby || lease.spec.holder_identity == self.view.holder {
            self.fence();
            return Err(Failure::Fenced);
        }
        if !current.sample.fresh(now, Duration::MAX) {
            self.observed_version.clear();
            return Ok(false);
        }
        self.view.observed.clone_from(&lease.spec.holder_identity);
        lease.marker().clone_into(&mut self.view.mirror);
        if self.observed_version != lease.metadata.resource_version {
            self.observed_version
                .clone_from(&lease.metadata.resource_version);
            self.since = current.sample.received;
        }
        // An incumbent's wall timestamp is never evidence of expiry.
        Ok(self.view.observed.is_empty() || current.sample.received >= self.since + LEASE)
    }

    fn issue(&mut self, base: Observation, now: Now) -> Result<Write> {
        if self.view.role == Role::Fenced || !base.sample.clock_ok(now) {
            return Err(Failure::Stale);
        }
        let mut lease = base.lease;
        let previous = lease.spec;
        let renew = previous.holder_identity == self.view.holder;
        if renew != self.grant.is_some() {
            return Err(Failure::InvalidLease);
        }
        // Sampling intent and reserving the issue serial share one lock. A cold
        // image may be staged, but cannot authorize a successor during warmup.
        self.issued += 1;
        let annotations = &mut lease.metadata.annotations;
        let previous_marker = if self.view.role == Role::Leader && !self.wanted.is_empty() {
            annotations.insert(MIRROR.to_owned(), self.wanted.clone())
        } else {
            annotations.remove(MIRROR)
        }
        .unwrap_or_default();
        let stamp = DateTime::<Utc>::from(now.wall).to_rfc3339_opts(SecondsFormat::Micros, true);
        let transitions = previous
            .lease_transitions
            .unwrap_or_default()
            .checked_add(i32::from(!renew && !previous.holder_identity.is_empty()))
            .ok_or(Failure::InvalidLease)?;
        lease.spec = Spec {
            holder_identity: self.view.holder.clone(),
            lease_duration_seconds: LEASE.as_secs(),
            acquire_time: if renew {
                previous.acquire_time.clone()
            } else {
                Some(stamp.clone())
            },
            renew_time: Some(stamp),
            lease_transitions: Some(transitions),
        };
        Ok(Write {
            lease,
            base: base.sample,
            previous,
            previous_marker,
            serial: self.issued,
        })
    }

    fn confirm(
        &mut self,
        write: Write,
        current: &Observation,
        cutoff: Duration,
        now: Now,
    ) -> Result<()> {
        if self.view.role == Role::Fenced
            || !current.sample.fresh(now, cutoff)
            || write.serial != self.issued
            || write.serial <= self.view.serial
            || !write.confirms(&current.lease)
        {
            self.fence();
            return Err(Failure::InvalidLease);
        }
        if self.grant.is_none() {
            self.view.observed.clear();
            self.view.role = Role::Acquired {
                previous: write.previous.holder_identity,
                marker: write.previous_marker,
            };
            self.cold_until = now.boot + QUARANTINE;
        }
        self.grant = Some(current.sample);
        self.view.serial = write.serial;
        current.lease.marker().clone_into(&mut self.view.mirror);
        Ok(())
    }

    fn promote(&mut self, proof: bool) {
        if let Role::Acquired { previous, marker } = &self.view.role {
            self.view.hot =
                proof && !previous.is_empty() && target(marker) == Some(self.view.holder.as_str());
            self.view.role = if self.view.hot {
                Role::Leader
            } else {
                Role::Quarantine
            };
        }
    }

    fn set_mirror(&mut self, marker: String) -> u64 {
        if matches!(self.view.role, Role::Quarantine | Role::Leader) {
            if marker.is_empty() || target(&marker).is_some_and(|peer| peer != self.view.holder) {
                self.wanted = marker;
            } else {
                self.fence();
            }
        }
        // A PUT already in flight cannot confirm even a same-value request.
        self.issued
    }
}

struct Election(Mutex<State>);

impl Election {
    fn access<T>(&self, f: impl FnOnce(&mut State, Now) -> T) -> T {
        let mut state = self.0.lock().expect("election state poisoned");
        let now = Now::read();
        state.refresh(now);
        f(&mut state, now)
    }
}

impl Authority for Election {
    fn view(&self) -> View {
        self.access(|state, _| state.view.clone())
    }

    fn finish_promotion(&self, hot: bool) {
        self.access(|state, _| state.promote(hot));
    }

    fn set_mirror(&self, marker: String) -> u64 {
        self.access(|state, _| state.set_mirror(marker))
    }
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    Observe,
    Reconcile,
    Cas(&'a Write),
}

struct Driver {
    election: Arc<Election>,
    pin: ElectionConfig,
    url: Url,
    client: Client,
}

impl Drop for Driver {
    fn drop(&mut self) {
        // Includes cancellation or an unexpected exit while acquiring/renewing.
        self.election.access(|state, _| state.fence());
    }
}

impl Driver {
    async fn request(&self, operation: Operation<'_>, cutoff: Duration) -> Result<Observation> {
        let started = boot();
        let deadline = cutoff.min(started + TIMEOUT);
        let budget = deadline.checked_sub(started).ok_or(Failure::Stale)?;
        let (lease, date) = tokio::time::timeout(budget, self.exchange(operation, deadline))
            .await
            .map_err(|_| Failure::Transport)??;
        let now = Now::read();
        let sample = Sample {
            started,
            received: now.boot,
            date,
        };
        if !sample.fresh(now, cutoff) {
            return Err(Failure::Stale);
        }
        Ok(Observation { lease, sample })
    }

    async fn exchange(
        &self,
        operation: Operation<'_>,
        deadline: Duration,
    ) -> Result<(Lease, SystemTime)> {
        // Projected service account credentials rotate without a process restart.
        let token = tokio::fs::read_to_string(&self.pin.token)
            .await
            .map_err(|_| Failure::Credential)?;
        let token = token.trim();
        if token.is_empty() || !token.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(Failure::Credential);
        }
        let request = match operation {
            // Only discovery may observe the watch cache. A stale version can
            // delay takeover, but cannot win the UID/resourceVersion CAS.
            Operation::Observe => self
                .client
                .get(self.url.clone())
                .query(&[("resourceVersion", "0")]),
            Operation::Reconcile => self.client.get(self.url.clone()),
            Operation::Cas(update) => self.client.put(self.url.clone()).json(&update.lease),
        }
        .bearer_auth(token)
        .header(header::ACCEPT, "application/json");
        self.election.access(|state, now| {
            if state.view.role == Role::Fenced
                || now.boot >= deadline
                || matches!(operation, Operation::Cas(update) if !update.base.clock_ok(now))
            {
                Err(Failure::Stale)
            } else {
                Ok(())
            }
        })?;
        let mut response = request.send().await.map_err(|err| {
            if err.is_timeout() || err.is_request() && !err.is_connect() {
                Failure::Transport
            } else {
                Failure::InvalidLease
            }
        })?;
        if response.status() != StatusCode::OK {
            return Err(Failure::Rejected(response.status()));
        }
        let dates = response.headers().get_all(header::DATE);
        let mut dates = dates.iter();
        let date = dates
            .next()
            .and_then(|d| d.to_str().ok())
            .and_then(|d| httpdate::parse_http_date(d).ok())
            .ok_or(Failure::Stale)?;
        if dates.next().is_some() {
            return Err(Failure::Stale);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Transport)? {
            if bytes.len() + chunk.len() > REPLY_LIMIT {
                return Err(Failure::InvalidLease);
            }
            bytes.extend_from_slice(&chunk);
        }
        let lease: Lease = serde_json::from_slice(&bytes).map_err(|_| Failure::InvalidLease)?;
        if !lease.valid(&self.pin) {
            return Err(Failure::InvalidLease);
        }
        Ok((lease, date))
    }

    async fn cas(&self, base: Observation, renew: bool) -> Result<Observation> {
        let cutoff = if renew {
            base.sample.started + AUTHORITY
        } else {
            base.sample.received + TIMEOUT
        };
        let mut write = self.election.access(|state, now| state.issue(base, now))?;
        let confirmed = match self.request(Operation::Cas(&write), cutoff).await {
            Err(
                Failure::Transport
                | Failure::Rejected(
                    StatusCode::INTERNAL_SERVER_ERROR
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT,
                ),
            ) if renew => {
                // A single readback may identify a safe base. It never extends
                // authority or acknowledges the marker: require another CAS,
                // still under the original confirmed grant's deadline.
                let current = self.request(Operation::Reconcile, cutoff).await?;
                if !write.can_retry_from(&current.lease) {
                    return Err(Failure::InvalidLease);
                }
                write = self
                    .election
                    .access(|state, now| state.issue(current, now))?;
                self.request(Operation::Cas(&write), cutoff).await?
            }
            result => result?,
        };
        self.election
            .access(|state, now| state.confirm(write, &confirmed, cutoff, now))?;
        Ok(confirmed)
    }

    async fn run(&self) -> Result<()> {
        let mut grant = None;
        let mut last_error = None;
        while Arc::strong_count(&self.election) > 1 {
            let tick = boot();
            if self
                .election
                .access(|state, _| state.view.role == Role::Fenced)
            {
                return Err(Failure::Fenced);
            }
            if let Some(last) = grant.take() {
                grant = Some(self.cas(last, true).await?);
            } else {
                match self.request(Operation::Observe, Duration::MAX).await {
                    Ok(current) => {
                        last_error = None;
                        if self
                            .election
                            .access(|state, now| state.eligible(&current, now))?
                        {
                            match self.cas(current, false).await {
                                // Only a definitive lost initial race is retriable.
                                Err(Failure::Rejected(StatusCode::CONFLICT)) => {
                                    self.election
                                        .access(|state, _| state.observed_version.clear());
                                }
                                result => grant = Some(result?),
                            }
                        }
                    }
                    Err(error) => {
                        self.election
                            .access(|state, _| state.observed_version.clear());
                        if last_error != Some(error) {
                            eprintln!("election observation failed: {error:?}");
                            last_error = Some(error);
                        }
                    }
                }
            }
            tokio::time::sleep((tick + CADENCE).saturating_sub(boot())).await;
        }
        Ok(())
    }
}

fn label(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub fn start(config: ElectionConfig) -> anyhow::Result<Arc<dyn Authority>> {
    ensure!(
        label(&config.namespace)
            && config.name.len() <= 253
            && config.name.split('.').all(label)
            && !config.uid.trim().is_empty(),
        "invalid election Lease identity"
    );
    let mut url = Url::parse(&config.api).context("invalid Kubernetes API URL")?;
    ensure!(
        url.scheme() == "https"
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "Kubernetes API must be an HTTPS origin"
    );
    url.set_path(&format!(
        "/apis/{API_VERSION}/namespaces/{}/leases/{}",
        config.namespace, config.name
    ));
    url.set_query(Some("timeout=1s"));
    let roots =
        Certificate::from_pem_bundle(&std::fs::read(&config.ca).context("reading Kubernetes CA")?)?;
    ensure!(!roots.is_empty(), "empty Kubernetes CA bundle");
    let mut builder = Client::builder()
        .use_rustls_tls()
        .tls_built_in_root_certs(false)
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never());
    for root in roots {
        builder = builder.add_root_certificate(root);
    }
    let election = Arc::new(Election(Mutex::new(State::new(nonce()))));
    let driver = Driver {
        election: Arc::clone(&election),
        pin: config,
        url,
        client: builder.build()?,
    };
    tokio::spawn(async move {
        if let Err(err) = driver.run().await {
            drop(driver);
            eprintln!("election fenced: {err:?}");
        }
    });
    Ok(election)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::UNIX_EPOCH;

    fn at(ms: u64) -> Now {
        let boot = Duration::from_millis(ms);
        Now {
            wall: UNIX_EPOCH + boot,
            boot,
        }
    }

    fn observation(ms: u64, version: &str, holder: &str, marker: &str) -> Observation {
        let now = at(ms);
        let lease = serde_json::from_value(json!({
            "apiVersion": API_VERSION, "kind": "Lease",
            "metadata": {"namespace":"ns", "name":"election", "uid":"pin",
                "resourceVersion":version, "annotations":{(MIRROR):marker, "unrelated":"keep"}},
            "spec":{"holderIdentity":holder,"leaseDurationSeconds":3}
        }))
        .unwrap();
        Observation {
            lease,
            sample: Sample {
                started: now.boot,
                received: now.boot,
                date: UNIX_EPOCH + Duration::from_secs(ms / 1000),
            },
        }
    }

    fn committed(write: &Write, ms: u64) -> Observation {
        let mut response = observation(ms, "next", "me", write.lease.marker());
        response.lease.metadata.resource_version = format!("v{}", write.serial);
        response.lease.spec =
            serde_json::from_value(serde_json::to_value(&write.lease.spec).unwrap()).unwrap();
        response
    }

    fn acquire(previous: &str, marker: &str) -> (State, Observation) {
        let mut state = State::new("me".into());
        let write = state
            .issue(observation(0, "original", previous, marker), at(0))
            .unwrap();
        assert!(write.lease.marker().is_empty());
        assert_eq!(write.lease.metadata.annotations["unrelated"], "keep");
        let current = committed(&write, 0);
        state.confirm(write, &current, TIMEOUT, at(0)).unwrap();
        assert_eq!(
            state.view.role,
            Role::Acquired {
                previous: previous.into(),
                marker: marker.into()
            }
        );
        (state, current)
    }

    #[test]
    fn pins_the_object_and_only_a_pristine_lease_allows_empty_holder() {
        let pin = ElectionConfig {
            api: String::new(),
            namespace: "ns".into(),
            name: "election".into(),
            uid: "pin".into(),
            ca: Default::default(),
            token: Default::default(),
        };
        let mut current = observation(0, "opaque", "", "");
        assert!(current.lease.valid(&pin));
        assert!(State::new("me".into()).eligible(&current, at(0)).unwrap());
        current.lease.spec.lease_transitions = Some(1);
        assert!(!current.lease.valid(&pin));
        current.lease.spec.holder_identity = "other".into();
        current.lease.metadata.uid = "replacement".into();
        assert!(!current.lease.valid(&pin));
    }

    #[test]
    fn standby_requires_three_seconds_on_one_version_after_observation_loss() {
        let mut state = State::new("me".into());
        for (ms, version, expected) in [
            (0, "a", false),
            (2900, "b", false),
            (3000, "b", false),
            (5900, "b", false),
            (7000, "b", false),
            (9999, "b", false),
            (10000, "b", true),
        ] {
            let sample = observation(ms, version, "other", "me/stream");
            let now = if ms == 5900 { at(6900) } else { at(ms) };
            assert_eq!(state.eligible(&sample, now).unwrap(), expected);
        }
        assert_eq!(state.view.observed, "other");
        assert_eq!(state.view.mirror, "me/stream");
        assert_eq!(
            state.eligible(&observation(10100, "c", "me", ""), at(10100)),
            Err(Failure::Fenced)
        );
    }

    #[test]
    fn late_or_skewed_responses_never_restore_authority() {
        for ms in [1500, 2000] {
            let (mut state, base) = acquire("old", "me/stream");
            state.promote(true);
            let start = ms - if ms == 1500 { 1000 } else { 1 };
            let write = state.issue(base, at(start)).unwrap();
            let mut reply = committed(&write, start);
            reply.sample.received = at(ms).boot;
            state.refresh(at(ms));
            assert!(state.confirm(write, &reply, AUTHORITY, at(ms)).is_err());
            assert_eq!(state.view.role, Role::Fenced);
            assert!(!state.view.hot);
        }
        let (mut state, _) = acquire("old", "me/stream");
        state.promote(true);
        let mut stepped = at(500);
        stepped.wall += MAX_SKEW + Duration::from_nanos(1);
        state.refresh(stepped);
        state.refresh(at(600));
        assert_eq!(state.view.role, Role::Fenced);
    }

    #[test]
    fn cold_barrier_requires_continuous_authority_and_suppresses_staged_marker() {
        for (previous, marker, proof) in [
            ("", "me/stream", true),
            ("old", "other/stream", true),
            ("old", "me/", true),
            ("old", "me/a/b", true),
            ("old", "me/stream", false),
        ] {
            let (mut state, _) = acquire(previous, marker);
            state.promote(proof);
            assert_eq!(state.view.role, Role::Quarantine);
            state.refresh(at(26000));
            assert_eq!(state.view.role, Role::Fenced);
        }
        let (mut state, mut current) = acquire("old", "");
        state.promote(false);
        state.set_mirror("next/stream".into());
        for second in 1..=26 {
            let now = at(second * 1000);
            state.refresh(now);
            let cutoff = current.sample.started + AUTHORITY;
            let write = state.issue(current, now).unwrap();
            current = committed(&write, second * 1000);
            state.confirm(write, &current, cutoff, now).unwrap();
            if second < 26 {
                assert_eq!(state.view.role, Role::Quarantine);
                assert!(state.view.mirror.is_empty());
            }
        }
        assert_eq!(state.view.role, Role::Leader);
        assert!(!state.view.hot);
        assert_eq!(state.view.mirror, "next/stream");
    }

    #[test]
    fn unchanged_version_requires_exact_previous_spec_and_marker() {
        let (mut state, current) = acquire("old", "me/stream");
        state.promote(true);
        let mut readback = current.lease;
        let base = Observation {
            lease: serde_json::from_value(serde_json::to_value(&readback).unwrap()).unwrap(),
            sample: current.sample,
        };
        let write = state.issue(base, at(500)).unwrap();
        assert!(write.can_retry_from(&readback));
        assert!(!write.confirms(&readback));
        readback
            .metadata
            .annotations
            .insert(MIRROR.into(), "peer/unknown".into());
        assert!(!write.can_retry_from(&readback));
        readback.metadata.annotations.remove(MIRROR);
        readback.spec.holder_identity = "successor".into();
        assert!(!write.can_retry_from(&readback));
    }

    #[test]
    fn readback_is_not_confirmation_and_inflight_cas_cannot_cross_a_new_barrier() {
        let (mut state, current) = acquire("old", "me/stream");
        state.promote(true);
        assert_eq!(state.view.role, Role::Leader);
        state.set_mirror("next/stream".into());
        let lost = state.issue(current, at(500)).unwrap();
        let barrier = state.set_mirror(String::new());
        let mut readback = committed(&lost, 800);
        assert!(lost.can_retry_from(&readback.lease));
        readback.lease.metadata.annotations.remove(MIRROR);
        assert!(!lost.can_retry_from(&readback.lease));
        readback
            .lease
            .metadata
            .annotations
            .insert(MIRROR.into(), "next/stream".into());
        assert!(state.view.serial < barrier);
        assert!(state.view.mirror.is_empty());
        let retry = state.issue(readback, at(900)).unwrap();
        let same_value_barrier = state.set_mirror(String::new());
        let current = committed(&retry, 900);
        state.confirm(retry, &current, AUTHORITY, at(900)).unwrap();
        assert!(state.view.mirror.is_empty());
        assert!(state.view.serial > barrier);
        assert_eq!(state.view.serial, same_value_barrier);
        let next = state.issue(current, at(1400)).unwrap();
        let current = committed(&next, 1400);
        state
            .confirm(next, &current, at(2900).boot, at(1400))
            .unwrap();
        assert!(state.view.serial > same_value_barrier);
    }
}
