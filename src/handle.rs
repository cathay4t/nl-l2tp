// SPDX-License-Identifier: MIT

use std::sync::Arc;

use futures_util::{Stream, StreamExt, future::ready};
use genetlink::{GenetlinkHandle, RawGenlMessage};
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use netlink_packet_generic::GenlMessage;
use netlink_packet_l2tp::{
    L2tpAttribute, L2tpCmd, L2tpMessage, L2tpSessionId, L2tpTunnelId,
};
use netlink_proto::ConnectionHandle;

use crate::{ErrorKind, L2tpError, L2tpSession, L2tpTunnel};

/// A handle for issuing L2TP generic-netlink requests.
///
/// Cloning the handle is cheap and shares the underlying connection and
/// generic-netlink family ID cache.
#[derive(Clone, Debug)]
pub struct L2tpHandle {
    handle: GenetlinkHandle,
}

impl From<GenetlinkHandle> for L2tpHandle {
    fn from(handle: GenetlinkHandle) -> Self {
        Self { handle }
    }
}

impl From<ConnectionHandle<RawGenlMessage>> for L2tpHandle {
    fn from(handle: ConnectionHandle<RawGenlMessage>) -> Self {
        Self::from(GenetlinkHandle::from(handle))
    }
}

impl L2tpHandle {
    pub(crate) fn new(handle: GenetlinkHandle) -> Self {
        Self::from(handle)
    }

    /// Create the tunnel defined by `config`.
    pub async fn add_tunnel(
        &self,
        config: &L2tpTunnel,
    ) -> Result<(), L2tpError> {
        self.do_request(config.build(L2tpCmd::TunnelCreate)?).await
    }

    /// Delete the tunnel defined by `config`.
    pub async fn delete_tunnel(
        &self,
        config: &L2tpTunnel,
    ) -> Result<(), L2tpError> {
        self.do_request(config.build(L2tpCmd::TunnelDelete)?).await
    }

    /// Create the session defined by `config`.
    pub async fn add_session(
        &self,
        config: &L2tpSession,
    ) -> Result<(), L2tpError> {
        self.do_request(config.build(L2tpCmd::SessionCreate)?).await
    }

    /// Delete the session defined by `config`.
    pub async fn delete_session(
        &self,
        config: &L2tpSession,
    ) -> Result<(), L2tpError> {
        self.do_request(config.build(L2tpCmd::SessionDelete)?).await
    }

    /// Dump every tunnel of the current network namespace.
    ///
    /// The kernel ignores tunnel IDs in dump requests; use
    /// [L2tpHandle::lookup_tunnel] to query one tunnel.
    pub async fn dump_tunnels(&self) -> Result<Vec<L2tpTunnel>, L2tpError> {
        let message = L2tpMessage::new(L2tpCmd::TunnelGet);
        let mut stream =
            self.execute(NLM_F_REQUEST | NLM_F_DUMP, message).await?;

        let mut tunnels = Vec::new();
        while let Some(reply) = stream.next().await {
            tunnels.push(L2tpTunnel::from(reply?));
        }
        Ok(tunnels)
    }

    /// Query one tunnel of the current network namespace by its local tunnel
    /// ID.
    pub async fn lookup_tunnel(
        &self,
        tunnel_id: impl Into<L2tpTunnelId>,
    ) -> Result<L2tpTunnel, L2tpError> {
        let mut message = L2tpMessage::new(L2tpCmd::TunnelGet);
        message.attributes = vec![L2tpAttribute::TunnelId(tunnel_id.into())];
        Ok(L2tpTunnel::from(self.get_one("tunnel", message).await?))
    }

    /// Dump every session of the current network namespace.
    ///
    /// The kernel ignores tunnel and session IDs in dump requests; use
    /// [L2tpHandle::lookup_session] to query one session.
    pub async fn dump_sessions(&self) -> Result<Vec<L2tpSession>, L2tpError> {
        let message = L2tpMessage::new(L2tpCmd::SessionGet);
        let mut stream =
            self.execute(NLM_F_REQUEST | NLM_F_DUMP, message).await?;

        let mut sessions = Vec::new();
        while let Some(reply) = stream.next().await {
            sessions.push(L2tpSession::from(reply?));
        }
        Ok(sessions)
    }

    /// Query one session by its local tunnel ID and local session ID.
    pub async fn lookup_session(
        &self,
        tunnel_id: impl Into<L2tpTunnelId>,
        session_id: impl Into<L2tpSessionId>,
    ) -> Result<L2tpSession, L2tpError> {
        let mut message = L2tpMessage::new(L2tpCmd::SessionGet);
        message.attributes = vec![
            L2tpAttribute::TunnelId(tunnel_id.into()),
            L2tpAttribute::SessionId(session_id.into()),
        ];
        Ok(L2tpSession::from(self.get_one("session", message).await?))
    }

    /// Send a complete netlink request and return the kernel replies.
    ///
    /// The generic-netlink family ID is resolved automatically. Unlike the
    /// high-level operations, this method does not consume acknowledgements
    /// or dump termination messages, and preserves outer netlink headers and
    /// generic-netlink metadata.
    pub async fn request(
        &self,
        message: NetlinkMessage<GenlMessage<L2tpMessage>>,
    ) -> Result<
        impl Stream<
            Item = Result<NetlinkMessage<GenlMessage<L2tpMessage>>, L2tpError>,
        > + Send
        + use<>,
        L2tpError,
    > {
        let request_for_error = message.clone();
        let request_for_stream = message.clone();
        self.handle
            .request(message)
            .await
            .map(move |stream| {
                stream.map(move |reply| {
                    reply.map_err(|err| {
                        L2tpError::from_genetlink_error(
                            err,
                            Some(&request_for_stream),
                        )
                    })
                })
            })
            .map_err(|err| {
                L2tpError::from_genetlink_error(err, Some(&request_for_error))
            })
    }

    async fn execute(
        &self,
        nl_header_flags: u16,
        message: L2tpMessage,
    ) -> Result<
        impl Stream<Item = Result<L2tpMessage, L2tpError>> + use<>,
        L2tpError,
    > {
        let mut nl_msg =
            NetlinkMessage::from(GenlMessage::from_payload(message));
        nl_msg.header.flags = nl_header_flags;
        let request = nl_msg.clone();
        let stream = self.request(nl_msg).await?;
        Ok(parse_nl_msg_stream(request, stream))
    }

    async fn get_one(
        &self,
        what: &str,
        message: L2tpMessage,
    ) -> Result<L2tpMessage, L2tpError> {
        let mut stream =
            self.execute(NLM_F_REQUEST | NLM_F_ACK, message).await?;

        let mut replies = Vec::new();
        while let Some(reply) = stream.next().await {
            replies.push(reply?);
        }
        match replies.len() {
            0 => Err(L2tpError::new(
                ErrorKind::Bug,
                format!("received no reply for targeted {what} get"),
            )),
            1 => Ok(replies.remove(0)),
            count => Err(L2tpError::new(
                ErrorKind::Bug,
                format!("received {count} replies for targeted {what} get"),
            )),
        }
    }

    async fn do_request(&self, message: L2tpMessage) -> Result<(), L2tpError> {
        // A successful request is acknowledged with an `NLMSG_ERROR`
        // message without an error code, which ends the reply stream
        // without yielding an item, therefore an error is the only way a
        // request fails.
        let mut stream =
            self.execute(NLM_F_REQUEST | NLM_F_ACK, message).await?;
        while let Some(reply) = stream.next().await {
            reply?;
        }
        Ok(())
    }
}

fn parse_nl_msg_stream(
    nl_msg: NetlinkMessage<GenlMessage<L2tpMessage>>,
    stream: impl Stream<
        Item = Result<NetlinkMessage<GenlMessage<L2tpMessage>>, L2tpError>,
    >,
) -> impl Stream<Item = Result<L2tpMessage, L2tpError>> {
    let nl_msg = Arc::new(nl_msg);

    stream.filter_map(move |reply| {
        let nl_msg = Arc::clone(&nl_msg);
        ready(match reply {
            Ok(reply_msg) => {
                let (header, payload) = reply_msg.into_parts();
                match payload {
                    NetlinkPayload::InnerMessage(genl_msg) => {
                        let (_genl_hdr, l2tp_msg, _family_id) =
                            genl_msg.into_parts();
                        Some(Ok(l2tp_msg))
                    }
                    // An acknowledgement holds no error code and completes
                    // the request.
                    NetlinkPayload::Error(err) if err.is_ack() => None,
                    NetlinkPayload::Error(err) => {
                        Some(Err(L2tpError::from_netlink_error(
                            err,
                            Some(nl_msg.as_ref()),
                        )))
                    }
                    // A dump reports its error code in the message which
                    // ends the dump. A zero-sized done message has no code.
                    NetlinkPayload::Done(done) => match done.code {
                        None | Some(0) => None,
                        Some(code) => Some(Err(L2tpError::netlink_dump_error(
                            code,
                            Some(nl_msg.as_ref()),
                        ))),
                    },
                    NetlinkPayload::Noop => None,
                    // An overrun message holds raw bytes of a message which
                    // could not be read, attach the request instead.
                    NetlinkPayload::Overrun(_) => {
                        Some(Err(L2tpError::with_netlink_message(
                            ErrorKind::Bug,
                            "Netlink message overrun, messages were lost",
                            Some((*nl_msg).clone()),
                        )))
                    }
                    payload => Some(Err(L2tpError::unexpected_message(
                        NetlinkMessage::new(header, payload),
                    ))),
                }
            }
            Err(e) => Some(Err(e)),
        })
    })
}

#[cfg(test)]
mod tests {
    use futures_util::stream;
    use netlink_packet_core::{DoneMessage, ErrorMessage, NetlinkHeader};
    use netlink_packet_l2tp::{L2tpAttribute, L2tpTunnelId};

    use super::*;

    type NetlinkMsg = NetlinkMessage<GenlMessage<L2tpMessage>>;

    fn inner_message() -> NetlinkMsg {
        let mut message = L2tpMessage::new(L2tpCmd::TunnelGet);
        message.attributes =
            vec![L2tpAttribute::TunnelId(L2tpTunnelId::new(1000))];
        NetlinkMessage::from(GenlMessage::from_payload(message))
    }

    fn acknowledgement() -> NetlinkMsg {
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(ErrorMessage::default()),
        )
    }

    fn error(code: i32) -> NetlinkMsg {
        let mut error_message = ErrorMessage::default();
        error_message.code = code;
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Error(error_message),
        )
    }

    fn done(code: Option<i32>) -> NetlinkMsg {
        let done_message = match code {
            Some(code) => DoneMessage::new(code),
            None => DoneMessage::empty(),
        };
        NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Done(done_message),
        )
    }

    async fn parse_replies(
        replies: Vec<NetlinkMsg>,
    ) -> Vec<Result<L2tpMessage, L2tpError>> {
        let replies: Vec<Result<NetlinkMsg, L2tpError>> =
            replies.into_iter().map(Ok).collect();
        parse_nl_msg_stream(inner_message(), stream::iter(replies))
            .collect()
            .await
    }

    #[tokio::test]
    async fn acknowledgement_and_done_are_not_errors() {
        let replies = parse_replies(vec![
            inner_message(),
            done(Some(0)),
            done(None),
            acknowledgement(),
        ])
        .await;

        assert_eq!(replies.len(), 1);
        assert!(replies[0].is_ok());
    }

    #[tokio::test]
    async fn netlink_error_is_reported() {
        let replies = parse_replies(vec![error(-22)]).await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind, ErrorKind::KernelError);
        assert!(
            err.msg.contains("Invalid argument"),
            "unexpected error message: {}",
            err.msg
        );
    }

    #[tokio::test]
    async fn dump_error_is_reported() {
        let replies = parse_replies(vec![done(Some(-19))]).await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind, ErrorKind::KernelError);
        assert!(
            err.msg.contains("No such device"),
            "unexpected error message: {}",
            err.msg
        );
    }

    #[tokio::test]
    async fn overrun_is_reported() {
        let replies = parse_replies(vec![NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(Vec::new()),
        )])
        .await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind, ErrorKind::Bug);
    }

    #[tokio::test]
    async fn stream_error_is_forwarded() {
        let replies: Vec<Result<NetlinkMsg, L2tpError>> =
            vec![Err(L2tpError::new(ErrorKind::IoError, "connection closed"))];
        let replies =
            parse_nl_msg_stream(inner_message(), stream::iter(replies))
                .collect::<Vec<_>>()
                .await;

        assert_eq!(replies.len(), 1);
        let err = replies[0].as_ref().expect_err("expected an error");
        assert_eq!(err.kind, ErrorKind::IoError);
        assert_eq!(err.msg, "connection closed");
    }
}
