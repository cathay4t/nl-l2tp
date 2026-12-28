// SPDX-License-Identifier: MIT

use std::io;

use genetlink::{GenetlinkHandle, RawGenlMessage};
use netlink_proto::{Connection, NetlinkUnsolicitedStream, sys::AsyncSocket};

use crate::L2tpHandle;

/// Create a new L2TP connection using the default socket.
///
/// With the default `tokio_socket` feature this uses Tokio; with
/// `async_io_socket` enabled and `tokio_socket` disabled it uses async-io.
///
/// Returns the connection future, a [L2tpHandle] for sending requests, and
/// the stream of unsolicited messages. Spawn or await the connection future
/// for requests to be processed.
#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[allow(clippy::type_complexity)]
pub fn new_connection() -> io::Result<(
    Connection<RawGenlMessage>,
    L2tpHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)> {
    new_connection_with_socket()
}

/// Create a new L2TP connection using the specified async socket type.
#[allow(clippy::type_complexity)]
pub fn new_connection_with_socket<S>() -> io::Result<(
    Connection<RawGenlMessage, S>,
    L2tpHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)>
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) =
        genetlink::new_connection_with_socket().map_err(io::Error::other)?;
    // The kernel reports the result of a dump in the message which ends the
    // dump, forward it so that a failed dump is not silently truncated.
    conn.set_forward_done(true);
    Ok((conn, L2tpHandle::new(handle), messages))
}

/// Create a new L2TP connection from an existing socket.
#[allow(clippy::type_complexity)]
pub fn from_socket<S>(
    socket: S,
) -> (
    Connection<RawGenlMessage, S>,
    L2tpHandle,
    NetlinkUnsolicitedStream<RawGenlMessage>,
)
where
    S: AsyncSocket,
{
    let (mut conn, handle, messages) = netlink_proto::from_socket(socket);
    // The kernel reports the result of a dump in the message which ends the
    // dump, forward it so that a failed dump is not silently truncated.
    conn.set_forward_done(true);
    (
        conn,
        L2tpHandle::new(GenetlinkHandle::new(handle)),
        messages,
    )
}
