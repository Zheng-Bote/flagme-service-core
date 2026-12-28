//! Geordnetes Beenden bei SIGTERM und SIGINT.

use tokio::signal::unix::{SignalKind, signal};

/// Liefert ein Future, das beim ersten Signal endet.
pub fn signal_received() -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    })
}
