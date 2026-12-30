//! Wer ruft auf? (AD-38, AD-54)
//!
//! Unter Linux zählt allein die uid aus `SO_PEERCRED`, zugeordnet über die Unix-User
//! `flagme-<service>`. Nur unter macOS, wo alle Services denselben User haben, nennt
//! der Aufrufer seinen Namen; dieser Ersatz fehlt in Linux-Builds vollständig.

use flagme_contracts::Permission;
use flagme_contracts::common::v1::{ErrorReason, Principal, principal::Kind};
use http::Request;
use tonic::{Code, Extensions, Status};
use uuid::Uuid;

use crate::rejection;

/// Metadatum mit dem Namen des Aufrufers, nur im Dev-Ersatz.
#[cfg(target_os = "macos")]
pub(crate) const HEADER: &str = "x-flagme-caller";

/// Der einzige Service, der einen Principal erzeugen darf (AD-8).
const PRINCIPAL_SOURCE: &str = "api";

#[derive(Debug, thiserror::Error)]
pub enum CallerError {
    #[error("/etc/passwd: {0}")]
    Io(#[from] std::io::Error),
    #[error("Benutzer flagme-{0} fehlt oder ist nicht eindeutig")]
    User(&'static str),
}

/// Geprüfter Aufrufer; `server` legt ihn in die Extensions der Anfrage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller(pub(crate) &'static str);

impl Caller {
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.0
    }
}

/// Nimmt den Principal einer Anfrage an, aber nur von der api (AD-38).
pub fn principal(extensions: &Extensions, principal: Option<Principal>) -> Result<Kind, Status> {
    if extensions.get::<Caller>().map(|c| c.0) != Some(PRINCIPAL_SOURCE) {
        return Err(Status::permission_denied("Principal nicht erlaubt"));
    }
    principal
        .and_then(|p| p.kind)
        .ok_or_else(|| Status::invalid_argument("Principal fehlt"))
}

/// Dem Principal fehlt eine Berechtigung. Der Service hält das im Audit-Log fest, bevor
/// er antwortet; ohne Konto gibt es dort nichts festzuhalten.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Berechtigung {} fehlt", permission.as_str())]
pub struct Denied {
    /// `None` bei einem anonymen Principal oder unlesbarer Konto-ID.
    pub account: Option<Uuid>,
    pub permission: Permission,
}

impl From<Denied> for Status {
    fn from(_: Denied) -> Self {
        rejection::status(
            Code::PermissionDenied,
            ErrorReason::PermissionMissing,
            "Berechtigung fehlt",
        )
    }
}

/// Konto-ID eines Principal, der die Berechtigung hat (AD-10). Ein unbekannter Name im
/// Principal erlaubt nichts.
pub fn permitted(principal: &Kind, permission: Permission) -> Result<Uuid, Denied> {
    let Kind::User(user) = principal else {
        return Err(Denied {
            account: None,
            permission,
        });
    };
    let account = Uuid::parse_str(&user.user_id).ok();
    let has = user.permissions.iter().any(|p| p == permission.as_str());
    account.filter(|_| has).ok_or(Denied {
        account,
        permission,
    })
}

/// Die Services, die überhaupt aufrufen dürfen, und woran man sie erkennt.
#[derive(Debug)]
pub(crate) struct Callers {
    #[cfg(not(target_os = "macos"))]
    users: Vec<(u32, &'static str)>,
    #[cfg(target_os = "macos")]
    names: Vec<&'static str>,
}

impl Callers {
    /// Fehlt der User eines erlaubten Aufrufers, ist die Einrichtung falsch und der
    /// Service startet nicht.
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn load(names: &[&'static str]) -> Result<Self, CallerError> {
        let users = users(&std::fs::read_to_string("/etc/passwd")?, names)?;
        Ok(Self { users })
    }

    #[cfg(target_os = "macos")]
    #[allow(clippy::unnecessary_wraps)] // gleiche Signatur wie unter Linux
    pub(crate) fn load(names: &[&'static str]) -> Result<Self, CallerError> {
        Ok(Self {
            names: names.to_vec(),
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub(crate) fn identify<B>(&self, request: &Request<B>) -> Option<Caller> {
        let info = request
            .extensions()
            .get::<tonic::transport::server::UdsConnectInfo>()?;
        let uid = info.peer_cred?.uid();
        let (_, name) = self.users.iter().find(|(user, _)| *user == uid)?;
        Some(Caller(name))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn identify<B>(&self, request: &Request<B>) -> Option<Caller> {
        let named = request.headers().get(HEADER)?.as_bytes();
        let name = self.names.iter().find(|n| n.as_bytes() == named)?;
        Some(Caller(name))
    }

    /// Für Tests: Der eigene Prozess gilt als `name`.
    #[cfg(test)]
    pub(crate) fn this_process_is(name: &'static str) -> Self {
        #[cfg(target_os = "macos")]
        return Self { names: vec![name] };
        #[cfg(not(target_os = "macos"))]
        {
            use std::os::unix::fs::MetadataExt as _;
            let own = tempfile::NamedTempFile::new().unwrap();
            let uid = own.path().metadata().unwrap().uid();
            Self {
                users: vec![(uid, name)],
            }
        }
    }
}

/// uids der User `flagme-<name>`. Jeder muss genau einmal vorkommen und eine eigene uid
/// haben, sonst wären zwei Aufrufer nicht zu unterscheiden.
#[cfg(any(not(target_os = "macos"), test))]
fn users(passwd: &str, names: &[&'static str]) -> Result<Vec<(u32, &'static str)>, CallerError> {
    let mut found: Vec<(u32, &'static str)> = Vec::new();
    for &name in names {
        let mut uids = passwd.lines().filter_map(|line| {
            let mut fields = line.split(':');
            let user = fields.next()?.strip_prefix("flagme-")?;
            (user == name).then(|| fields.nth(1)?.parse::<u32>().ok())
        });
        let (Some(Some(uid)), None) = (uids.next(), uids.next()) else {
            return Err(CallerError::User(name));
        };
        if found.iter().any(|(other, _)| *other == uid) {
            return Err(CallerError::User(name));
        }
        found.push((uid, name));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flagme_contracts::common::v1::{AnonymousPrincipal, UserPrincipal};
    const PASSWD_FILE: &str = "root:x:0:0:root:/root:/bin/bash
flagme-api:x:990:990:FlagMe api:/:/usr/sbin/nologin
flagme-iam:x:989:989:FlagMe iam:/:/usr/sbin/nologin
xflagme-web:x:5:5::/:/bin/sh
";

    #[test]
    fn users_come_from_passwd() {
        assert_eq!(
            users(PASSWD_FILE, &["iam", "api"]).unwrap(),
            [(989, "iam"), (990, "api")]
        );
    }

    #[test]
    fn missing_or_ambiguous_users_stop_the_start() {
        for (extra, name) in [
            ("", "web"),
            ("flagme-web:x::1::/:/bin/sh", "web"),
            ("flagme-web:x:990:1::/:/bin/sh", "web"),
            ("flagme-web:x:1:1::/:\nflagme-web:x:2:2::/:", "web"),
        ] {
            let passwd = format!("{PASSWD_FILE}{extra}");
            assert!(matches!(
                users(&passwd, &["api", name]),
                Err(CallerError::User("web"))
            ));
        }
    }

    #[test]
    fn a_permission_is_required_by_its_exact_name() {
        let account = Uuid::from_u128(7);
        let user = |id: &str, permissions: &[&str]| {
            Kind::User(UserPrincipal {
                user_id: id.into(),
                group_ids: vec![],
                permissions: permissions.iter().map(|&p| p.into()).collect(),
            })
        };
        let id = account.to_string();
        let wanted = Permission::UserRead;
        let denied = |account| {
            Err(Denied {
                account,
                permission: wanted,
            })
        };
        let anonymous = Kind::Anonymous(AnonymousPrincipal::default());
        for (principal, expected) in [
            (user(&id, &["image.edit", "user.read"]), Ok(account)),
            (user(&id, &[]), denied(Some(account))),
            (user(&id, &["user.manage"]), denied(Some(account))),
            // Unbekannte Namen, auch Rollen, erlauben nichts.
            (
                user(&id, &["admin", "*", "user", "user.read ", "USER.READ"]),
                denied(Some(account)),
            ),
            (user("", &["user.read"]), denied(None)),
            (anonymous, denied(None)),
        ] {
            assert_eq!(permitted(&principal, wanted), expected, "{principal:?}");
        }
    }

    #[test]
    fn a_missing_permission_differs_from_a_forbidden_caller() {
        let denied = Denied {
            account: None,
            permission: Permission::UserRead,
        };
        let status = Status::from(denied);
        assert_eq!(status.code(), Code::PermissionDenied);
        let reason = rejection::reason(&status);
        assert_eq!(reason, Some(ErrorReason::PermissionMissing));
        let foreign = principal(&Extensions::new(), None).unwrap_err();
        assert_eq!(foreign.code(), Code::PermissionDenied);
        assert_eq!(rejection::reason(&foreign), None);
    }

    #[test]
    fn only_api_may_name_a_principal() {
        let anonymous = || {
            Some(Principal {
                kind: Some(Kind::Anonymous(AnonymousPrincipal::default())),
            })
        };
        let from = |caller: Option<&'static str>| {
            let mut extensions = Extensions::new();
            if let Some(name) = caller {
                extensions.insert(Caller(name));
            }
            extensions
        };
        assert!(principal(&from(Some("api")), anonymous()).is_ok());
        for caller in [None, Some("iam"), Some("")] {
            let denied = principal(&from(caller), anonymous()).unwrap_err();
            assert_eq!(denied.code(), Code::PermissionDenied);
        }
        let user = Principal {
            kind: Some(Kind::User(UserPrincipal::default())),
        };
        assert!(principal(&from(Some("api")), Some(user)).is_ok());
        for missing in [None, Some(Principal { kind: None })] {
            let refused = principal(&from(Some("api")), missing).unwrap_err();
            assert_eq!(refused.code(), Code::InvalidArgument);
        }
    }
}
