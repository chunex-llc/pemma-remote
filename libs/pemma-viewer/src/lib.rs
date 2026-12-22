//! The staff viewer's side of a Pemma Support session.
//!
//! A staff member clicks "Remote in" in Pemma's admin site; their browser opens a link
//! (`pemma-remote://view?v=1&server=...&session=...&key=...`); the viewer opens a window onto the
//! salon PC. The viewer reaches the salon PC only through Pemma: for every TCP connection the
//! RustDesk client core wants to make to the remote side, it opens one WebSocket to Pemma's server
//! (see `docs/pemma.md`, "The viewer's transport") and carries the bytes through it.
//!
//! - [`link`]: the link, parsed strictly, and the host it names pinned.
//! - [`messages`]: why a stream ended, as plain sentences.
//! - [`stream`]: one stream: the WebSocket, and the loopback socket the client core talks to.
//! - [`session`]: a session's streams, and what the window says when it ends.
//!
//! Nothing here depends on RustDesk, so it is tested without it.

pub mod link;
pub mod messages;
pub mod session;
pub mod stream;
/// A stand-in for Pemma's server, for tests and for trying the viewer on a box (development builds).
#[cfg(feature = "dev")]
pub mod stub;

pub use link::{parse_link, LinkError, ViewerKey, ViewerLink};
pub use messages::EndReason;
pub use session::Session;

/// Caps the log level at `debug`, for good measure: the WebSocket library prints a whole request at
/// `trace`, `Authorization` header included. A viewer calls this before its logger starts and again
/// when it becomes a viewer, whatever `RUST_LOG` said.
pub fn clamp_log_level() {
    if log::max_level() > log::LevelFilter::Debug {
        log::set_max_level(log::LevelFilter::Debug);
    }
}
