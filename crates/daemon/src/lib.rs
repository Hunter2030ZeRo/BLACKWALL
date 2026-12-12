#![forbid(unsafe_code)]

mod config;
mod control;
mod dashboard;
mod engine;
mod model;
mod notice;
mod proxy;
mod semantic;

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use blackwall_event::AssetId;
pub use blackwall_event::SystemIntegrity;
use blackwall_reflex::{Agent, ParallelAgent};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn validate(config: &Path) -> Result<()> {
    config::Compiled::read(config)?;
    Ok(())
}

pub fn status(socket: &Path) -> Result<Vec<u8>> {
    control::request(socket, control::Command::Status)
}

pub fn report_security(socket: &Path, route: u8, finding: &str) -> Result<()> {
    let finding = serde_json::from_value(serde_json::Value::String(finding.to_owned()))?;
    control::request(socket, control::Command::Security { route, finding })?;
    Ok(())
}

pub fn record_integrity(socket: &Path, asset: u32, integrity: SystemIntegrity) -> Result<()> {
    control::request(
        socket,
        control::Command::Integrity {
            asset: AssetId(asset),
            integrity,
        },
    )?;
    Ok(())
}

pub fn serve(config: &Path, socket: &Path) -> Result<()> {
    let config = config::Compiled::read(config)?;
    let agent = ParallelAgent::new(config.asset)?;
    serve_compiled(config, socket, agent)
}

pub fn serve_with_agent(config: &Path, socket: &Path, agent: impl Agent) -> Result<()> {
    let config = config::Compiled::read(config)?;
    serve_compiled(config, socket, agent)
}

fn serve_compiled(config: config::Compiled, socket: &Path, agent: impl Agent) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (result, worker) = runtime.block_on(run(config, socket, agent))?;
    // Shut down network tasks and release inbox senders before joining the agent.
    drop(runtime);
    if worker.join().is_err() {
        eprintln!("BLACKWALL agent stopped unexpectedly");
    }
    result?;
    Ok(())
}

async fn run(
    config: config::Compiled,
    socket: &Path,
    agent: impl Agent,
) -> Result<(io::Result<()>, JoinHandle<()>)> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut reload = signal(SignalKind::hangup())?;
    let listener = TcpListener::bind(config.listener).await?;
    let address = listener.local_addr()?;
    let (_socket_path, control) = control::SocketPath::bind(socket)?;
    let dashboard = match config.dashboard {
        Some(dashboard) => {
            let listener = TcpListener::bind(dashboard.listen).await?;
            let address = listener.local_addr()?;
            Some((listener, address, dashboard))
        }
        None => None,
    };
    let (inbox, messages) = mpsc::channel(1024);
    let (proposals, mut actions) = mpsc::channel(32);
    let (stop, shutdown) = watch::channel(false);
    let engine = Arc::new(engine::Engine::new(
        config.asset,
        config.policy,
        config.reflex,
        inbox,
        notice::Notices::new(config.agent_notice)?,
        config.access_routes,
    ));
    if dashboard.is_some() {
        engine.sample_activity();
    }
    let proxy = Arc::new(proxy::Proxy::new(
        Arc::clone(&engine),
        config.upstream,
        config.upstream_host,
        &config.limits,
    )?);
    let worker = engine::spawn(
        Arc::downgrade(&engine),
        config.graph,
        agent,
        messages,
        proposals,
        config.cerebral,
    )?;

    let queue = engine.queue.downgrade();
    let path = Arc::new(config.config_path);
    tokio::spawn(async move {
        while reload.recv().await.is_some() {
            let path = Arc::clone(&path);
            let settings =
                tokio::task::spawn_blocking(move || config::read_cerebral(&path).map_err(|_| ()))
                    .await;
            let Ok(Ok(settings)) = settings else {
                eprintln!("Invalid Cerebral reload, keeping previous configuration");
                continue;
            };
            let Some(queue) = queue.upgrade() else { break };
            if queue
                .send(engine::Message::Reload(settings.map(Box::new)))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    eprintln!(
        "BLACKWALL listening on {address} ({:?})",
        config.policy.rules().mode
    );
    if let Some((listener, address, dashboard)) = dashboard {
        eprintln!("BLACKWALL dashboard on http://{address}/");
        let engine = Arc::clone(&engine);
        let dashboard_shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(error) = dashboard
                .serve(listener, address, engine, dashboard_shutdown)
                .await
            {
                eprintln!("BLACKWALL dashboard stopped: {error}");
            }
        });
    }
    let defense = proxy::serve(
        listener,
        proxy,
        config.limits.max_connections,
        shutdown.clone(),
    );
    let control = control::serve(
        control,
        Arc::clone(&engine),
        config.dependency_assets,
        shutdown.clone(),
    );
    tokio::spawn(async move {
        let mut shutdown = shutdown;
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                action = actions.recv() => match action {
                    Some(proposal) => engine.execute(proposal),
                    None => break,
                }
            }
        }
    });

    let result = {
        tokio::pin!(defense, control);
        let (result, drain_defense) = tokio::select! {
            result = &mut defense => (result, false),
            result = &mut control => (result, true),
            _ = terminate.recv() => (Ok(()), true),
            _ = interrupt.recv() => (Ok(()), true),
        };
        let _ = stop.send(true);
        if drain_defense {
            let _ = defense.await;
        }
        result
    };
    Ok((result, worker))
}
