#[path = "memleased/clients.rs"]
mod clients;

use anyhow::{Context, Result};
use clap::Parser;
use memlease::{
    ElectionConfig, Role, election,
    replication::Replicated,
    rpc::{
        Command, Empty, Frame, Health, Reply,
        mirror_server::{Mirror, MirrorServer},
        registry_server::{Registry, RegistryServer},
    },
    transport::{MAX_FRAME, RemotePeer, Tls},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    sync::Mutex,
    time::{MissedTickBehavior, interval, timeout},
};
use tonic::{Request, Response, Status, transport::Server};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    #[arg(long)]
    config: PathBuf,
    /// Reload client permissions from this JSON file instead of config.clients.
    #[arg(long)]
    clients_file: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: SocketAddr,
    peer: String,
    peer_sha256: String,
    tls: Tls,
    #[serde(default, deserialize_with = "clients::present")]
    clients: Option<clients::Entries>,
    election: ElectionConfig,
}

// Permission changes and registry operations share one serialization point.
struct State {
    clients: clients::Access,
    registry: Replicated,
}

struct Service {
    peer: String,
    state: Arc<Mutex<State>>,
}

// The chain is verified by rustls before routing. Only its leaf identifies the caller.
fn fingerprint<T>(req: &Request<T>) -> Option<String> {
    let certs = req.peer_certs()?;
    Some(format!("{:x}", Sha256::digest(certs.first()?.as_ref())))
}

#[tonic::async_trait]
impl Registry for Service {
    async fn execute(&self, req: Request<Command>) -> Result<Response<Reply>, Status> {
        let pin = fingerprint(&req);
        let mut state = timeout(Duration::from_millis(700), self.state.clone().lock_owned())
            .await
            .map_err(|_| Status::resource_exhausted("registry busy"))?;
        let cmd = req.into_inner();
        // Cancellation may drop a tonic handler at any await. Once a delta can be
        // in flight, the task must run through acknowledgement or disarm.
        let reply = tokio::spawn(async move {
            let State { clients, registry } = &mut *state;
            let id = clients.authorize(pin.as_deref())?;
            registry
                .execute(id, &cmd)
                .await
                .ok_or_else(|| Status::failed_precondition("not serving"))
        })
        .await
        .map_err(|_| Status::internal("registry task stopped"))??;
        Ok(Response::new(reply))
    }

    async fn inspect(&self, req: Request<Empty>) -> Result<Response<Health>, Status> {
        let pin = fingerprint(&req);
        let mut state = self.state.lock().await;
        let mut health = state.registry.health();
        state.clients.inspect(pin.as_deref(), &mut health)?;
        Ok(Response::new(health))
    }
}

#[tonic::async_trait]
impl Mirror for Service {
    async fn exchange(&self, req: Request<Frame>) -> Result<Response<Frame>, Status> {
        if fingerprint(&req).as_deref() != Some(self.peer.as_str()) {
            return Err(Status::permission_denied("not the replication peer"));
        }
        let frame = req.into_inner();
        if frame.data.len() > MAX_FRAME {
            return Err(Status::resource_exhausted("replica frame too large"));
        }
        let data = self
            .state
            .lock()
            .await
            .registry
            .receive(&frame.data)
            .map_err(|_| Status::aborted("replication rejected"))?;
        Ok(Response::new(Frame { data }))
    }
}

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let args = Args::parse();
    // No task may continue serving after a panic in an election or replication task.
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        report(info);
        std::process::abort()
    }));
    let cfg: Config = serde_json::from_slice(
        &std::fs::read(&args.config).context("reading daemon configuration")?,
    )
    .map_err(|_| anyhow::anyhow!("invalid daemon configuration"))?;
    let (tls, own_pin) = cfg.tls.server_with_leaf()?;
    let clients =
        clients::Access::start(cfg.clients, args.clients_file, &cfg.peer_sha256, own_pin)?;
    let peer = Arc::new(RemotePeer::new(cfg.tls.channel(&cfg.peer)?));
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    let authority = election::start(cfg.election)?;
    let state = Arc::new(Mutex::new(State {
        clients,
        registry: Replicated::new(authority.clone(), peer),
    }));
    let service = Arc::new(Service {
        peer: cfg.peer_sha256,
        state: state.clone(),
    });
    let server = Server::builder()
        .tls_config(tls)?
        .concurrency_limit_per_connection(64)
        .add_service(RegistryServer::from_arc(service.clone()).max_decoding_message_size(8192))
        .add_service(MirrorServer::from_arc(service).max_decoding_message_size(MAX_FRAME + 8))
        .serve_with_incoming(
            tonic::transport::server::TcpIncoming::from(listener).with_nodelay(Some(true)),
        );
    let maintain = async {
        let mut timer = interval(Duration::from_millis(100));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut previous = None;
        loop {
            timer.tick().await;
            if authority.view().role == Role::Fenced {
                anyhow::bail!("election authority fenced; exiting this incarnation");
            }
            let mut state = state.lock().await;
            state.clients.apply_pending();
            state.registry.tick().await;
            let health = state.registry.health();
            let current = (health.role, health.mode);
            if previous.as_ref() != Some(&current) {
                eprintln!(
                    "role={} mode={} hot={} index={}",
                    current.0, current.1, health.hot, health.index
                );
                previous = Some(current);
            }
        }
    };
    tokio::select! {
        result = server => result.context("serving memlease"),
        result = maintain => result,
    }
}
