use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use blackwall_event::{AssetId, IntegritySource, Signal, SignalKind, SystemIntegrity};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::Result;
use crate::engine::{Engine, Message};

const TIMEOUT: Duration = Duration::from_secs(3);
const MAX_COMMAND: u64 = 1024;
const MAX_RESPONSE: u64 = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Command {
    Status,
    Security {
        route: u8,
        finding: blackwall_event::Finding,
    },
    Integrity {
        asset: AssetId,
        integrity: SystemIntegrity,
    },
}

pub(crate) struct SocketPath {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl SocketPath {
    pub fn bind(path: &Path) -> io::Result<(Self, UnixListener)> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "control socket requires a private directory (0700)",
            ));
        }
        let listener = UnixListener::bind(path)?;
        let metadata = fs::symlink_metadata(path)?;
        let cleanup = Self {
            path: path.to_owned(),
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok((cleanup, listener))
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && meta.dev() == self.dev && meta.ino() == self.ino
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) async fn serve(
    listener: UnixListener,
    engine: Arc<Engine>,
    dependency_assets: Vec<AssetId>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut connections = JoinSet::new();
    let dependency_assets = Arc::new(dependency_assets);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if connections.len() < 4 => {
                let (stream, _) = accepted?;
                let engine = Arc::clone(&engine);
                let allowed = Arc::clone(&dependency_assets);
                connections.spawn(async move {
                    let _ = timeout(TIMEOUT, handle(stream, &engine, &allowed)).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle(
    mut stream: UnixStream,
    engine: &Engine,
    dependency_assets: &[AssetId],
) -> Result<()> {
    let mut input = Vec::with_capacity(128);
    BufReader::new(&mut stream)
        .take(MAX_COMMAND)
        .read_until(b'\n', &mut input)
        .await?;
    let command = input
        .strip_suffix(b"\n")
        .and_then(|line| serde_json::from_slice(line).ok());
    let response = match command {
        Some(Command::Security { route, finding }) => match engine.report(route, finding) {
            Ok(()) => br#"{"ok":true}"#.to_vec(),
            Err(message) => error(message),
        },
        Some(Command::Status) => {
            let (send, receive) = oneshot::channel();
            match engine.queue.try_send(Message::Snapshot(send)) {
                Ok(()) => receive.await.unwrap_or_else(|_| error("agent stopped")),
                Err(_) => error("agent inbox unavailable"),
            }
        }
        Some(Command::Integrity { asset, integrity }) if dependency_assets.contains(&asset) => {
            let signal = Signal {
                asset,
                at_ms: engine.now(),
                kind: SignalKind::Integrity {
                    integrity,
                    source: IntegritySource::Operator,
                },
            };
            let (reply, receive) = oneshot::channel();
            match engine.queue.try_send(Message::Health { signal, reply }) {
                Ok(()) if receive.await.is_ok() => br#"{"ok":true}"#.to_vec(),
                _ => error("agent inbox unavailable"),
            }
        }
        Some(Command::Integrity { .. }) => {
            error("integrity updates require a configured dependency asset")
        }
        None => error("invalid command"),
    };
    stream.write_all(&response).await?;
    stream.write_all(b"\n").await?;
    Ok(())
}

fn error(message: &str) -> Vec<u8> {
    serde_json::json!({"error": message})
        .to_string()
        .into_bytes()
}

pub(crate) fn request(path: &Path, command: Command) -> Result<Vec<u8>> {
    let mut stream = std::os::unix::net::UnixStream::connect(path)?;
    stream.set_read_timeout(Some(TIMEOUT + Duration::from_secs(1)))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    serde_json::to_writer(&mut stream, &command)?;
    stream.write_all(b"\n")?;
    let mut response = Vec::new();
    stream.take(MAX_RESPONSE).read_to_end(&mut response)?;
    if response.len() as u64 == MAX_RESPONSE || response.last() != Some(&b'\n') {
        return Err(io::Error::other("incomplete or oversized control response").into());
    }
    #[derive(Deserialize)]
    struct ErrorResponse {
        error: String,
    }
    if let Ok(rejected) = serde_json::from_slice::<ErrorResponse>(&response) {
        return Err(io::Error::other(rejected.error).into());
    }
    Ok(response)
}
