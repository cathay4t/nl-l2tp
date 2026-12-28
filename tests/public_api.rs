// SPDX-License-Identifier: MIT

use std::{any::type_name, fmt::Debug};

use nl_l2tp::{
    ErrorKind, L2tpAttribute, L2tpCmd, L2tpCookie, L2tpEncapType, L2tpError,
    L2tpHandle, L2tpIfName, L2tpL2SpecType, L2tpMessage, L2tpPeerCookie,
    L2tpPeerSessionId, L2tpPeerTunnelId, L2tpPwType, L2tpSession,
    L2tpSessionId, L2tpStatsAttribute, L2tpTunnel, L2tpTunnelId, genetlink,
    packet_core, packet_generic, packet_l2tp, proto, sys,
};

async fn shared_handle_operations_compile(
    handle: &L2tpHandle,
    tunnel: &L2tpTunnel,
    session: &L2tpSession,
) {
    let _ = handle.add_tunnel(tunnel).await;
    let _ = handle.delete_tunnel(tunnel).await;
    let _ = handle.add_session(session).await;
    let _ = handle.delete_session(session).await;
    let _ = handle.dump_tunnels().await;
    let _ = handle.lookup_tunnel(L2tpTunnelId::new(1000)).await;
    let _ = handle.dump_sessions().await;
    let _ = handle
        .lookup_session(L2tpTunnelId::new(1000), L2tpSessionId::new(5))
        .await;

    let message = packet_core::NetlinkMessage::from(
        packet_generic::GenlMessage::from_payload(
            packet_l2tp::L2tpMessage::new(L2tpCmd::TunnelGet),
        ),
    );
    let _ = handle.request(message).await;
}

#[test]
fn handles_are_clone_and_debug() {
    fn assert_traits<T: Clone + Debug>() {}

    assert_traits::<L2tpHandle>();
}

#[test]
fn l2tp_handle_wraps_existing_connections() {
    let _: fn(genetlink::GenetlinkHandle) -> L2tpHandle = L2tpHandle::from;
    let _: fn(
        proto::ConnectionHandle<genetlink::RawGenlMessage>,
    ) -> L2tpHandle = L2tpHandle::from;
}

#[test]
fn shared_handle_signatures_are_usable() {
    let _ = shared_handle_operations_compile;
}

#[test]
fn public_dependency_paths_are_reexported() {
    let _ = type_name::<genetlink::RawGenlMessage>();
    let _ =
        type_name::<packet_core::NetlinkMessage<packet_l2tp::L2tpMessage>>();
    let _ =
        type_name::<packet_generic::GenlMessage<packet_l2tp::L2tpMessage>>();
    let _ = type_name::<proto::Connection<genetlink::RawGenlMessage>>();
    let _ = type_name::<sys::SocketAddr>();
}

#[test]
fn reachable_public_types_are_nameable() {
    let _ = type_name::<Option<L2tpAttribute>>();
    let _ = type_name::<Option<L2tpCmd>>();
    let _ = type_name::<Option<L2tpCookie>>();
    let _ = type_name::<Option<L2tpEncapType>>();
    let _ = type_name::<Option<L2tpError>>();
    let _ = type_name::<Option<L2tpHandle>>();
    let _ = type_name::<Option<L2tpIfName>>();
    let _ = type_name::<Option<L2tpL2SpecType>>();
    let _ = type_name::<Option<L2tpMessage>>();
    let _ = type_name::<Option<L2tpPeerCookie>>();
    let _ = type_name::<Option<L2tpPeerSessionId>>();
    let _ = type_name::<Option<L2tpPeerTunnelId>>();
    let _ = type_name::<Option<L2tpPwType>>();
    let _ = type_name::<Option<L2tpSession>>();
    let _ = type_name::<Option<L2tpSessionId>>();
    let _ = type_name::<Option<L2tpStatsAttribute>>();
    let _ = type_name::<Option<L2tpTunnel>>();
    let _ = type_name::<Option<L2tpTunnelId>>();
    let _ = type_name::<Option<ErrorKind>>();
}

#[test]
fn configs_use_typed_values() {
    let mut tunnel = L2tpTunnel::new(1000);
    tunnel.peer_tunnel_id = Some(L2tpPeerTunnelId::new(2000));
    tunnel.encap = Some(L2tpEncapType::Ip);
    assert_eq!(tunnel.tunnel_id, Some(L2tpTunnelId::new(1000)));
    assert_eq!(tunnel.peer_tunnel_id, Some(L2tpPeerTunnelId::new(2000)));

    let mut session = L2tpSession::new(1000, 5);
    session.peer_session_id = Some(L2tpPeerSessionId::new(6));
    session.ifname = Some(L2tpIfName::from_str_ref("l2tp0").unwrap());
    session.cookie = Some(L2tpCookie::new([1, 2, 3, 4]).unwrap());
    session.peer_cookie = Some(L2tpPeerCookie::new([5, 6, 7, 8]).unwrap());
    session.l2spec_type = L2tpL2SpecType::None;
    assert_eq!(session.session_id, Some(L2tpSessionId::new(5)));
    assert_eq!(
        session.ifname,
        Some(L2tpIfName::from_str_ref("l2tp0").unwrap())
    );
}

#[test]
fn l2tp_error_exposes_kind_and_message() {
    let err = L2tpError::new(ErrorKind::InvalidInput, "bad input");

    assert_eq!(err.kind, ErrorKind::InvalidInput);
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(err.msg, "bad input");
    assert_eq!(err.message(), "bad input");
    assert_eq!(err.to_string(), "invalid_input: bad input");
    assert_eq!(err.raw_os_error(), None);
    assert!(err.netlink_message().is_none());
}

#[cfg(any(feature = "tokio_socket", feature = "async_io_socket"))]
#[test]
#[allow(clippy::type_complexity)]
fn connection_constructor_uses_io_error() {
    let _: fn() -> std::io::Result<(
        proto::Connection<genetlink::RawGenlMessage>,
        L2tpHandle,
        proto::NetlinkUnsolicitedStream<genetlink::RawGenlMessage>,
    )> = nl_l2tp::new_connection;
}
