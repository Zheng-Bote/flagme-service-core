//! Fachliche Gründe in gRPC-Fehlern (AD-11).

use flagme_contracts::common::v1::ErrorReason;
use tonic::{Code, Status};
use tonic_types::{ErrorDetails, StatusExt as _};

const DOMAIN: &str = "flagme";

/// Fehler mit maschinenlesbarem Grund in `google.rpc.ErrorInfo`.
#[must_use]
pub fn status(code: Code, reason: ErrorReason, message: &'static str) -> Status {
    let details = ErrorDetails::with_error_info(reason.as_str_name(), DOMAIN, []);
    Status::with_error_details(code, message, details)
}

/// Grund eines empfangenen Fehlers. `None`: Er nennt keinen, ist also keine fachliche
/// Ablehnung. Ein unbekannter Grund, etwa eines neueren Service, ist `Unspecified`.
#[must_use]
pub fn reason(status: &Status) -> Option<ErrorReason> {
    let info = status.get_details_error_info()?;
    let known = ErrorReason::from_str_name(&info.reason).filter(|_| info.domain == DOMAIN);
    Some(known.unwrap_or(ErrorReason::Unspecified))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_survive_the_wire() {
        let sent = status(Code::NotFound, ErrorReason::SetupLinkInvalid, "x");
        let response: http::Response<()> = sent.into_http();
        let received = Status::from_header_map(response.headers()).unwrap();
        assert_eq!(received.code(), Code::NotFound);
        assert_eq!(reason(&received), Some(ErrorReason::SetupLinkInvalid));
    }

    #[test]
    fn unknown_reasons_are_not_mistaken_for_known_ones() {
        assert_eq!(reason(&Status::not_found("x")), None);
        for (name, domain) in [
            ("ERROR_REASON_FROM_THE_FUTURE", DOMAIN),
            ("ERROR_REASON_SETUP_LINK_INVALID", "example.com"),
        ] {
            let details = ErrorDetails::with_error_info(name, domain, []);
            let status = Status::with_error_details(Code::NotFound, "x", details);
            assert_eq!(reason(&status), Some(ErrorReason::Unspecified));
        }
    }
}
