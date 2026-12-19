# MemLease

MemLease is an in-memory lease and membership service for distributed processes.
It answers three questions: which processes have registered, where can I reach
one, and when does its lease expire?

Two Rust daemons share the registry. The active daemon serves clients and
replicates changes to the standby. The pair uses **one Kubernetes Lease for
leader election**, regardless of how many members register. Member heartbeats
do not write to Kubernetes or object storage. Neither daemon needs a persistent
volume.

**Status: experimental.** MemLease is not a durable database or a distributed
lock. A membership lease does not grant ownership of application data. Clients
must fence writes in their own storage system.

![Clients send heartbeats to the active MemLease daemon, which replicates to a standby. Both share one Kubernetes Lease. Application data and ownership go directly to storage.](assets/architecture.svg)

## Why we built MemLease

We wanted to keep idle costs low for apps running on AppThrust's free tier.
Storing application data in S3 let us replace every workerd process without
losing data. But even with no user traffic, each process still renewed its
membership record in S3 about once every three seconds.

In one idle test, **two workerd processes made 20 membership updates in
30 seconds**. At that rate, a pair running for 30 days would make about
1.73 million PUTs. At the Tokyo price we used for the estimate ($0.0047 per
1,000 PUTs), that was **$8.12 per month just to say “we're still here.”**
That estimate excludes reads, storage and compute. It is not a measure of
net savings.

We tried giving each process its own Kubernetes Lease. That removed the S3
heartbeat writes, but every additional process meant more work for the API
server and etcd. We wanted to share one election across many groups of
workers without making them share a membership list.

The key distinction was what had to survive a crash. A user's edits must
survive the loss of every process. A heartbeat only matters until it expires.
MemLease keeps those short-lived records in memory and copies them to a
standby so a single failure need not interrupt running workers. If both copies
are lost, it waits for earlier leases to expire rather than guessing which
workers are still alive.

## Build

Use Linux with Rust 1.95 or later and a C toolchain. Cargo supplies `protoc`.
Run these commands from the repository root:

```sh
cargo build --release --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

`target/release/memleased` runs the service. `target/release/memleasectl`
inspects the registry or relays requests from a local workerd process.

## Deploy a pair with Helm

The [chart](charts/memlease/) requires two schedulable nodes on different
hostnames. The following example uses Helm release `memlease` in an **existing**
Kubernetes namespace named `demo`. Set `KUBE_CONTEXT` to the target context and
`IMAGE` to a fully qualified image tag that the nodes can pull.

```sh
: "${KUBE_CONTEXT:?select a Kubernetes context}" "${IMAGE:?set a registry image tag}"
docker build -t "$IMAGE" .
docker push "$IMAGE"
```

### 1. Create the election Lease once

Use a new Lease for each independent pair. Helm deliberately does not own it.
The daemons pin its UID and can only get and update that named Lease. **Do not
recreate it to recover from an outage.** A new UID cannot prove that the old
processes have stopped.

```sh
k() { kubectl --context "$KUBE_CONTEXT" --namespace demo "$@"; }
k create -f - <<'YAML'
apiVersion: coordination.k8s.io/v1
kind: Lease
metadata:
  name: memlease-election
spec:
  leaseDurationSeconds: 3
YAML
```

### 2. Prepare mutual TLS

Use a dedicated CA. Issue separate leaf certificates and private keys for each
daemon and each client. For this example, set `PKI` to a private directory
outside the checkout containing `ca.crt` and the following PEM files:

| Files | Required certificate usage | DNS subject alternative name |
| --- | --- | --- |
| `a.crt`, `a.key` | Server and client | `memlease-a.demo.svc` |
| `b.crt`, `b.key` | Server and client | `memlease-b.demo.svc` |
| `client.crt`, `client.key` | Client | Not required |

The chart takes SHA-256 fingerprints of the **DER leaf certificates**, not the
PEM files. The client fingerprint identifies its logical namespace, writer
slot and advertised address. Clients cannot select another namespace in a
request. A logical namespace is independent of a Kubernetes namespace.

```sh
: "${PKI:?set the certificate directory}"
for member in a b; do
  k create secret generic "memlease-$member-tls" \
    --from-file=ca.crt="$PKI/ca.crt" \
    --from-file=tls.crt="$PKI/$member.crt" \
    --from-file=tls.key="$PKI/$member.key"
done
```

### 3. Install and check replication

Run the following in the same shell. Replace `worker-0.demo.svc:4000` with the
address the client actually advertises. Use a unique slot and address for each
member in a logical namespace. See [chart values](charts/memlease/values.yaml)
for resource requests and image pull policy.

```sh
pin() { openssl x509 -in "$PKI/$1.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f; }
lease_uid=$(k get lease memlease-election -o jsonpath='{.metadata.uid}')
cat > memlease-values.yaml <<YAML
image: "$IMAGE"
lease:
  name: memlease-election
  uid: "$lease_uid"
members:
  a: {secretName: memlease-a-tls, sha256: "$(pin a)"}
  b: {secretName: memlease-b-tls, sha256: "$(pin b)"}
clients:
  "$(pin client)":
    namespace: example
    slot: worker-0
    address: worker-0.demo.svc:4000
YAML
helm lint charts/memlease -f memlease-values.yaml
helm install memlease charts/memlease --kube-context "$KUBE_CONTEXT" \
  --namespace demo -f memlease-values.yaml --wait
k logs -l app.kubernetes.io/instance=memlease --prefix --tail=10
```

Running Pods do not prove that replication is ready. On a cold start, expect
at least 26 seconds of quarantine. Look for `role=leader mode=sync` on one
daemon and `role=standby` on the other. Use `status` below for current state.

## Connect a client

Put `memleasectl` on the `PATH` of a Linux client that can resolve and reach
both Services. Mount its CA, certificate and key at the paths below.
Save this as `client.json`:

```json
{
  "tls": {
    "ca": "/etc/memlease/ca.crt",
    "cert": "/etc/memlease/client.crt",
    "key": "/etc/memlease/client.key"
  },
  "endpoints": [
    "https://memlease-a.demo.svc:8443",
    "https://memlease-b.demo.svc:8443"
  ],
  "address": "worker-0.demo.svc:4000"
}
```

```sh
memleasectl --config client.json status
memleasectl --config client.json list
```

`status` prints one entry per endpoint in configuration order. An unreachable
endpoint appears as `null` and the command exits nonzero. `list` returns node
IDs in the authenticated namespace, including expired records. Use
`memleasectl --config client.json get NODE_ID` to inspect a record and its
opaque version. An empty registry is normal before the first registration.

### Change client access without restarting the pair

Chart 0.2 requires a daemon with `--clients-file`. It mounts one `clients.json`
ConfigMap in both Pods, separate from their fixed configuration. Changing
`clients` alone does not roll the StatefulSets. Alternatively, set
`clientPolicyConfigMap` to an existing ConfigMap in the release namespace and
leave `clients` empty. Only one controller should write that ConfigMap.
For standalone use, supply `--clients-file /path/to/clients.json` and omit
`clients` from the daemon config. The file contains the client map itself,
without an outer `clients` field. Replace it atomically, never via `subPath`.

Changes are **not simultaneous**. Check `memleasectl status` with a client
that remains authorized. Both endpoints must report a false
`clients_reload_failed` and the expected `clients_sha256` (the SHA-256 of the exact file bytes,
including any trailing newline). Until then an old grant may still work on
one replica. A malformed or unreadable update retains the last valid policy;
an explicit `{}` revokes all registry access, including client status checks.
Keep an independent monitoring identity if you need authenticated readback.

Rotate a client leaf without changing its writer slot:

1. Add `next_sha256` with the new leaf's fingerprint to the current entry.
   Wait for both members to apply it. Both certificates now identify the
   **same writer**; do not start a second writer.
2. Replace the relay's certificate and key at their existing paths, under
   the same CA. The relay checks the caller identity on both endpoints so a
   certificate for another slot cannot take over the socket. Wait for
   `client TLS identity reloaded` from the relay.
3. Replace the old map key with the new fingerprint and remove `next_sha256`.
   Verify both policy digests and confirm the old certificate is denied,
   including on already-open connections.

To revoke access, remove the entry entirely. This blocks further registry
operations, not previously acknowledged lease time. Do not assign that slot
to another process until the old writer has stopped or safely expired.
Changes to the daemon pair's certificates, CA, peer identity, election or
listen address are not client-policy changes and still require a separate
maintenance procedure.

### Register and renew over gRPC

Generate a client from [the v1 protocol](proto/memlease.proto). Call
`Registry.Execute` on the leader. `Registry.Inspect` works on either endpoint.

- **Create:** send `put` without a version. Generate a fresh 32-character
  lowercase hexadecimal node ID and a random `uint64` instance per process.
  Set `expires_ms` to Unix time in milliseconds plus 20,000. The server allows
  2 seconds of clock skew. Use the address bound to the client certificate.
- **Renew:** send `put` with the version returned by the last successful write.
  Keep the node, instance and address unchanged. Renew well before expiry;
  updates in the final 6 seconds are rejected. A client that cannot confirm
  renewal must stop acting before its lease expires.
- **Drain and leave:** set `draining` to `true` to stop accepting new work.
  Drain is irreversible. Release with `draining: true` and `expires_ms: 0`.
- **Collect:** expiry does not delete a record. A live member may use `remove`
  with the observed version only after checking that no work depends on it.
  The server requires more than 200 seconds past the recorded expiry.

Only gRPC `FailedPrecondition` signals a refusal before execution that permits
trying another endpoint. A timeout or lost response can mean the write took
effect. Read the record back before deciding what to do. Never interpret a
transport error as `MISSING`.

### Optional workerd relay

This requires a workerd build that supports `WORKERD_NODE_REGISTRY_SOCKET`.
The relay does not add socket support to stock workerd. Run one relay per
workerd process, under the same Unix user. Have the process supervisor
provision `/run/memlease` with mode `0700` and that user as its owner:

```sh
memleasectl --config client.json relay --socket /run/memlease/registry.sock
```

In the workerd process environment, set
`WORKERD_NODE_REGISTRY_SOCKET=/run/memlease/registry.sock`. Use the same
advertised address as `client.json`. The relay pins the first caller's process
credentials and writer identity. Restart it when replacing that process.
Only node membership moves to MemLease. Durable Object ownership, alarms and
data stay in the existing storage backend. Do not mix registry backends for
the same group of workers.

## Failure behavior and limits

| Condition | Behavior |
| --- | --- |
| Synchronized pair | The leader acknowledges a change only after the standby confirms it. |
| Leader lost | The standby can skip quarantine only if it wins a conditional election update and proves its process and replication stream match the previous leader's marker. Promotion does not extend member deadlines. |
| Standby lost or acknowledgement uncertain | The leader blocks service until a newer election update confirms the marker is cleared. Solo writes are not replicated. A new standby must receive a complete snapshot before fast takeover is possible again. |
| Both copies lost or proof missing | The new leader waits 26 seconds after acquisition before serving an empty registry. Clients must register again. |
| Kubernetes API unavailable | The leader stops serving when it can no longer prove authority. A fenced daemon exits and must be restarted. Slow control-plane storage can interrupt service even when both daemons are healthy. |

The election loop runs every 500 ms. Local leadership lasts at most 2 seconds
from the start of a confirmed update. A standby observes an unchanged held
Lease for at least 3 seconds before attempting acquisition. These are safety
timers, **not a failover SLA**. Keep host clocks synchronized. Before replacing
the election Lease or restoring a cluster, fence the old writers independently.

The registry admits up to 1,024 namespaces, 1,024 node IDs per namespace and
3,072 node IDs across the pair. Removed IDs remain as tombstones and count
toward these limits. At capacity, new registrations fail rather than evicting
records. Account for process churn, not just concurrent members.

## License

MemLease is licensed under the [Apache License 2.0](LICENSE).
