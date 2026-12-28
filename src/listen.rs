//! Sockets der Services (AD-23, AD-54).
//!
//! Unter Linux öffnet systemd den Socket und übergibt ihn. Nur unter macOS
//! bindet der Service selbst; dieser Ersatz fehlt in Linux-Builds vollständig.

use std::path::{Path, PathBuf};

use tokio::net::UnixListener;

#[derive(Debug, thiserror::Error)]
pub enum ListenError {
    #[error("Socket {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("systemd hat keinen passenden Socket übergeben")]
    NotActivated,
    #[error("systemd hat einen anderen Socket übergeben als {0}")]
    WrongSocket(PathBuf),
    #[error("Socket {0} wird schon benutzt")]
    InUse(PathBuf),
    #[error("{0} ist kein Socket")]
    NotASocket(PathBuf),
    #[error("Ordner {0} muss dem Benutzer allein gehören (0700)")]
    OpenDirectory(PathBuf),
}

/// Liefert den Socket des Service unter dem erwarteten Pfad.
pub async fn service_listener(path: &Path) -> Result<UnixListener, ListenError> {
    #[cfg(target_os = "macos")]
    return macos::bind(path).await;
    #[cfg(target_os = "linux")]
    return systemd::take(path);
}

#[cfg(target_os = "macos")]
pub use macos::dev_http_listener;

#[cfg(target_os = "linux")]
mod systemd {
    use super::{ListenError, Path, UnixListener};

    pub(super) fn take(path: &Path) -> Result<UnixListener, ListenError> {
        let io = |source| ListenError::Io {
            path: path.to_owned(),
            source,
        };
        let listener = listenfd::ListenFd::from_env()
            .take_unix_listener(0)
            .map_err(io)?
            .ok_or(ListenError::NotActivated)?;
        if listener.local_addr().map_err(io)?.as_pathname() != Some(path) {
            return Err(ListenError::WrongSocket(path.to_owned()));
        }
        listener.set_nonblocking(true).map_err(io)?;
        UnixListener::from_std(listener).map_err(io)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::io::ErrorKind;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    use tokio::net::{TcpListener, UnixStream};

    use super::{ListenError, Path, UnixListener};

    pub(super) async fn bind(path: &Path) -> Result<UnixListener, ListenError> {
        let io = |source| ListenError::Io {
            path: path.to_owned(),
            source,
        };
        let dir = path.parent().unwrap_or(Path::new("."));
        if std::fs::metadata(dir).map_err(io)?.mode() & 0o077 != 0 {
            return Err(ListenError::OpenDirectory(dir.to_owned()));
        }
        match std::fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_socket() => {
                return Err(ListenError::NotASocket(path.to_owned()));
            }
            // Nach einem Absturz bleibt die Socketdatei liegen; nur eine verwaiste wird entfernt.
            Ok(_) => match UnixStream::connect(path).await {
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(io)?;
                }
                Ok(_) => return Err(ListenError::InUse(path.to_owned())),
                Err(e) => return Err(io(e)),
            },
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        let listener = UnixListener::bind(path).map_err(io)?;
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)).map_err(io)?;
        Ok(listener)
    }

    /// HTTP-Port für den Angular-Dev-Server, nur auf der Loopback-Adresse.
    pub async fn dev_http_listener(port: u16) -> std::io::Result<TcpListener> {
        TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn replaces_only_orphaned_sockets() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
        let path = dir.path().join("s.sock");
        let first = service_listener(&path).await.unwrap();
        assert!(matches!(
            service_listener(&path).await,
            Err(ListenError::InUse(_))
        ));
        drop(first);
        assert!(path.exists());
        service_listener(&path).await.unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, "x").unwrap();
        assert!(matches!(
            service_listener(&file).await,
            Err(ListenError::NotASocket(_))
        ));
        assert!(file.exists());
    }

    #[tokio::test]
    async fn rejects_open_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o755)).unwrap();
        assert!(matches!(
            service_listener(&dir.path().join("s.sock")).await,
            Err(ListenError::OpenDirectory(_))
        ));
    }

    #[tokio::test]
    async fn http_port_is_loopback_only() {
        let listener = dev_http_listener(0).await.unwrap();
        assert!(listener.local_addr().unwrap().ip().is_loopback());
    }
}
