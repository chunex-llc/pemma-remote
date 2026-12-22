//! Why a stream ended, and what the window says about it.

/// How a stream (or a try at one) ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// Close code 4401 (or HTTP 401/403 before the upgrade): the link is no longer valid.
    LinkInvalid,
    /// Close code 4404 (or HTTP 404), or an ordinary close from Pemma: the session has ended.
    SessionEnded,
    /// Close code 4409 (or HTTP 409): the salon PC is not connected.
    PcNotConnected,
    /// Close code 4429 (or HTTP 429): too many connections for this session.
    TooManyConnections,
    /// Close code 1011, a network error, a certificate that did not check out, anything else.
    Unreachable,
    /// Pemma sent a text message, or broke the protocol some other way.
    ProtocolError,
    /// The viewer closed it (the window was closed, or the client core hung up).
    ClosedHere,
    /// The salon PC asked for something the viewer does not do (a password, a second factor, a
    /// message box, a re-authentication): the session is over, and the viewer shows no field.
    HostRefused,
}

impl EndReason {
    /// The sentence the window shows.
    pub fn sentence(&self) -> &'static str {
        match self {
            EndReason::LinkInvalid => {
                "This link is no longer valid. Start Remote in again from Pemma."
            }
            EndReason::SessionEnded => "The session has ended.",
            EndReason::PcNotConnected => "The salon PC is not connected.",
            EndReason::TooManyConnections => "Too many connections for this session.",
            EndReason::Unreachable => "Could not reach Pemma.",
            EndReason::ProtocolError => {
                "Pemma sent something this viewer does not understand. Start Remote in again from Pemma."
            }
            EndReason::ClosedHere => "The session was closed.",
            EndReason::HostRefused => {
                "The salon PC refused the connection. Start Remote in again from Pemma."
            }
        }
    }

    /// Whether trying again with the same link cannot help: the session is over for good.
    pub fn is_final(&self) -> bool {
        matches!(
            self,
            EndReason::LinkInvalid
                | EndReason::SessionEnded
                | EndReason::ProtocolError
                | EndReason::ClosedHere
                | EndReason::HostRefused
        )
    }

    /// From a WebSocket close code.
    pub fn from_close_code(code: u16) -> EndReason {
        match code {
            4401 => EndReason::LinkInvalid,
            4404 => EndReason::SessionEnded,
            4409 => EndReason::PcNotConnected,
            4429 => EndReason::TooManyConnections,
            // Closed in the ordinary way, or going away: Pemma ended it.
            1000 | 1001 => EndReason::SessionEnded,
            1002 | 1003 | 1007 | 1008 | 1009 | 1010 => EndReason::ProtocolError,
            // 1011 and everything else, 1005/1006 (no close frame) included.
            _ => EndReason::Unreachable,
        }
    }

    /// From the HTTP status of an upgrade Pemma refused.
    pub fn from_http_status(status: u16) -> EndReason {
        match status {
            401 | 403 => EndReason::LinkInvalid,
            404 => EndReason::SessionEnded,
            409 => EndReason::PcNotConnected,
            429 => EndReason::TooManyConnections,
            _ => EndReason::Unreachable,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_codes_become_the_sentences_pemma_specified() {
        assert_eq!(
            EndReason::from_close_code(4401).sentence(),
            "This link is no longer valid. Start Remote in again from Pemma."
        );
        assert_eq!(EndReason::from_close_code(4404).sentence(), "The session has ended.");
        assert_eq!(EndReason::from_close_code(4409).sentence(), "The salon PC is not connected.");
        assert_eq!(EndReason::from_close_code(4429).sentence(), "Too many connections for this session.");
        assert_eq!(EndReason::from_close_code(1011).sentence(), "Could not reach Pemma.");
        assert_eq!(EndReason::from_close_code(1006).sentence(), "Could not reach Pemma.");
        assert_eq!(EndReason::from_close_code(1000), EndReason::SessionEnded);
        assert_eq!(EndReason::from_close_code(1002), EndReason::ProtocolError);
        assert_eq!(EndReason::from_close_code(4999), EndReason::Unreachable);
    }

    #[test]
    fn http_refusals_map_the_same_way() {
        assert_eq!(EndReason::from_http_status(401), EndReason::LinkInvalid);
        assert_eq!(EndReason::from_http_status(403), EndReason::LinkInvalid);
        assert_eq!(EndReason::from_http_status(404), EndReason::SessionEnded);
        assert_eq!(EndReason::from_http_status(409), EndReason::PcNotConnected);
        assert_eq!(EndReason::from_http_status(429), EndReason::TooManyConnections);
        assert_eq!(EndReason::from_http_status(502), EndReason::Unreachable);
    }

    #[test]
    fn only_what_cannot_be_retried_is_final() {
        assert!(EndReason::LinkInvalid.is_final() && EndReason::SessionEnded.is_final());
        assert!(!EndReason::PcNotConnected.is_final() && !EndReason::Unreachable.is_final());
        assert!(!EndReason::TooManyConnections.is_final());
    }
}
