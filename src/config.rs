// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use netlink_packet_l2tp::{
    L2tpAttribute, L2tpCmd, L2tpCookie, L2tpEncapType, L2tpIfName,
    L2tpL2SpecType, L2tpMessage, L2tpPeerCookie, L2tpPeerSessionId,
    L2tpPeerTunnelId, L2tpProtoVersion, L2tpPwType, L2tpRecvSeq, L2tpSendSeq,
    L2tpSessionId, L2tpTunnelId, L2tpUdpCsum,
};

use crate::L2tpError;

/// Length of the default layer2 specific header.
const L2SPECTYPE_DEFAULT_LEN: u8 = 4;

/// Configuration of a L2TP tunnel, as accepted by `ip l2tp add tunnel` and
/// `ip l2tp del tunnel`, and as `ip l2tp show tunnel` reports it.
///
/// Use [L2tpTunnel::build] to turn the configuration into a
/// [L2tpMessage].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct L2tpTunnel {
    /// The local tunnel ID, `L2TP_ATTR_CONN_ID`.
    pub tunnel_id: Option<L2tpTunnelId>,
    /// The tunnel ID of the peer, `L2TP_ATTR_PEER_CONN_ID`.
    pub peer_tunnel_id: Option<L2tpPeerTunnelId>,
    /// The encapsulation type, UDP by default.
    pub encap: Option<L2tpEncapType>,
    /// The local address of the tunnel.
    pub local: Option<IpAddr>,
    /// The address of the peer.
    pub peer: Option<IpAddr>,
    /// The local UDP source port, only used by UDP tunnels.
    pub local_udp_port: Option<u16>,
    /// The peer UDP destination port, only used by UDP tunnels.
    pub peer_udp_port: Option<u16>,
    /// Whether UDP checksums are enabled, only used by IPv4 UDP tunnels.
    pub udp_csum: bool,
    /// Whether UDP checksums are enabled on transmit for IPv6, only used by
    /// IPv6 UDP tunnels.
    pub udp6_csum_tx: bool,
    /// Whether UDP checksums are enabled on receive for IPv6, only used by
    /// IPv6 UDP tunnels.
    pub udp6_csum_rx: bool,
}

impl Default for L2tpTunnel {
    fn default() -> Self {
        Self {
            tunnel_id: None,
            peer_tunnel_id: None,
            encap: None,
            local: None,
            peer: None,
            local_udp_port: None,
            peer_udp_port: None,
            udp_csum: false,
            udp6_csum_tx: true,
            udp6_csum_rx: true,
        }
    }
}

impl L2tpTunnel {
    /// Create a UDP tunnel config with the given local tunnel ID.
    pub fn new(tunnel_id: u32) -> Self {
        Self {
            tunnel_id: Some(L2tpTunnelId::new(tunnel_id)),
            encap: Some(L2tpEncapType::Udp),
            ..Default::default()
        }
    }

    /// Build the [L2tpMessage] of the `cmd` request for this configuration.
    pub fn build(&self, cmd: L2tpCmd) -> Result<L2tpMessage, L2tpError> {
        match cmd {
            L2tpCmd::TunnelCreate => self.build_create(),
            L2tpCmd::TunnelDelete => self.build_delete(),
            L2tpCmd::TunnelGet => Ok(self.build_get()),
            _ => Err(invalid_input(
                "only tunnel create, delete and get are supported",
            )),
        }
    }

    fn build_create(&self) -> Result<L2tpMessage, L2tpError> {
        let tunnel_id = self
            .tunnel_id
            .ok_or_else(|| invalid_input("tunnel_id is required"))?;
        let peer_tunnel_id = self
            .peer_tunnel_id
            .ok_or_else(|| invalid_input("peer_tunnel_id is required"))?;
        let local = self
            .local
            .ok_or_else(|| invalid_input("local address is required"))?;
        let peer = self
            .peer
            .ok_or_else(|| invalid_input("remote address is required"))?;
        let encap = self.encap.unwrap_or(L2tpEncapType::Udp);

        let mut attributes = vec![
            L2tpAttribute::TunnelId(tunnel_id),
            L2tpAttribute::PeerTunnelId(peer_tunnel_id),
            L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
            L2tpAttribute::EncapType(encap),
        ];

        match (local, peer) {
            (IpAddr::V4(local), IpAddr::V4(peer)) => {
                attributes.push(L2tpAttribute::IpSaddr(local));
                attributes.push(L2tpAttribute::IpDaddr(peer));
            }
            (IpAddr::V6(local), IpAddr::V6(peer)) => {
                attributes.push(L2tpAttribute::Ip6Saddr(local));
                attributes.push(L2tpAttribute::Ip6Daddr(peer));
            }
            (_, _) => {
                return Err(invalid_input(
                    "local and remote address families do not match",
                ));
            }
        }

        if encap == L2tpEncapType::Udp {
            let local_udp_port = self.local_udp_port.ok_or_else(|| {
                invalid_input("udp_sport is required for UDP tunnels")
            })?;
            let peer_udp_port = self
                .peer_udp_port
                .ok_or_else(|| invalid_input("udp_dport is required"))?;
            attributes.push(L2tpAttribute::UdpSport(local_udp_port));
            attributes.push(L2tpAttribute::UdpDport(peer_udp_port));
            if self.udp_csum {
                attributes.push(L2tpAttribute::UdpCsum(L2tpUdpCsum::Enabled));
            }
            if !self.udp6_csum_tx {
                attributes.push(L2tpAttribute::UdpZeroCsum6Tx);
            }
            if !self.udp6_csum_rx {
                attributes.push(L2tpAttribute::UdpZeroCsum6Rx);
            }
        }

        let mut message = L2tpMessage::new(L2tpCmd::TunnelCreate);
        message.attributes = attributes;
        Ok(message)
    }

    fn build_delete(&self) -> Result<L2tpMessage, L2tpError> {
        let tunnel_id = self
            .tunnel_id
            .ok_or_else(|| invalid_input("tunnel_id is required"))?;
        let mut message = L2tpMessage::new(L2tpCmd::TunnelDelete);
        message.attributes = vec![L2tpAttribute::TunnelId(tunnel_id)];
        Ok(message)
    }

    fn build_get(&self) -> L2tpMessage {
        let mut message = L2tpMessage::new(L2tpCmd::TunnelGet);
        if let Some(tunnel_id) = self.tunnel_id {
            message.attributes.push(L2tpAttribute::TunnelId(tunnel_id));
        }
        message
    }
}

impl From<L2tpMessage> for L2tpTunnel {
    fn from(msg: L2tpMessage) -> Self {
        let mut ret = Self::default();
        for attr in msg.attributes {
            match attr {
                L2tpAttribute::TunnelId(v) => ret.tunnel_id = Some(v),
                L2tpAttribute::PeerTunnelId(v) => ret.peer_tunnel_id = Some(v),
                L2tpAttribute::EncapType(v) => ret.encap = Some(v),
                L2tpAttribute::IpSaddr(v) => ret.local = Some(IpAddr::V4(v)),
                L2tpAttribute::IpDaddr(v) => ret.peer = Some(IpAddr::V4(v)),
                L2tpAttribute::Ip6Saddr(v) => ret.local = Some(IpAddr::V6(v)),
                L2tpAttribute::Ip6Daddr(v) => ret.peer = Some(IpAddr::V6(v)),
                L2tpAttribute::UdpSport(v) => ret.local_udp_port = Some(v),
                L2tpAttribute::UdpDport(v) => ret.peer_udp_port = Some(v),
                L2tpAttribute::UdpCsum(v) => ret.udp_csum = v.as_u8() != 0,
                L2tpAttribute::UdpZeroCsum6Tx => ret.udp6_csum_tx = false,
                L2tpAttribute::UdpZeroCsum6Rx => ret.udp6_csum_rx = false,
                _ => log::debug!("Unsupported tunnel L2tpAttribute {attr:?}"),
            }
        }
        ret
    }
}

/// Configuration of a L2TP session, as accepted by `ip l2tp add session`
/// and `ip l2tp del session`, and as `ip l2tp show session` reports it.
///
/// Use [L2tpSession::build] to turn the configuration into a
/// [L2tpMessage].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct L2tpSession {
    /// The ID of the tunnel the session belongs to, `L2TP_ATTR_CONN_ID`.
    pub tunnel_id: Option<L2tpTunnelId>,
    /// The tunnel ID of the peer, `L2TP_ATTR_PEER_CONN_ID`.
    pub peer_tunnel_id: Option<L2tpPeerTunnelId>,
    /// The local session ID, `L2TP_ATTR_SESSION_ID`.
    pub session_id: Option<L2tpSessionId>,
    /// The session ID of the peer, `L2TP_ATTR_PEER_SESSION_ID`.
    pub peer_session_id: Option<L2tpPeerSessionId>,
    /// The name of the network interface the kernel creates, only used
    /// when the session is created.
    pub ifname: Option<L2tpIfName>,
    /// The optional session cookie, 0, 4 or 8 bytes.
    pub cookie: Option<L2tpCookie>,
    /// The optional peer session cookie, 0, 4 or 8 bytes.
    pub peer_cookie: Option<L2tpPeerCookie>,
    /// Enable sequence numbers on receive.
    pub recv_seq: bool,
    /// Enable sequence numbers on transmit.
    pub send_seq: bool,
    /// The reorder timeout in milliseconds.
    pub reorder_timeout: Option<u64>,
    /// The layer2 specific header type, [L2tpL2SpecType::Default] by
    /// default.
    pub l2spec_type: L2tpL2SpecType,
    /// The length of the layer2 specific header, 4 for the default type.
    pub l2spec_len: u8,
}

impl Default for L2tpSession {
    fn default() -> Self {
        Self {
            tunnel_id: None,
            peer_tunnel_id: None,
            session_id: None,
            peer_session_id: None,
            ifname: None,
            cookie: None,
            peer_cookie: None,
            recv_seq: false,
            send_seq: false,
            reorder_timeout: None,
            l2spec_type: L2tpL2SpecType::Default,
            l2spec_len: L2SPECTYPE_DEFAULT_LEN,
        }
    }
}

impl L2tpSession {
    /// Create a session config for the given tunnel and session IDs.
    pub fn new(tunnel_id: u32, session_id: u32) -> Self {
        Self {
            tunnel_id: Some(L2tpTunnelId::new(tunnel_id)),
            session_id: Some(L2tpSessionId::new(session_id)),
            ..Default::default()
        }
    }

    /// Build the [L2tpMessage] of the `cmd` request for this configuration.
    pub fn build(&self, cmd: L2tpCmd) -> Result<L2tpMessage, L2tpError> {
        match cmd {
            L2tpCmd::SessionCreate => self.build_create(),
            L2tpCmd::SessionDelete => self.build_delete(),
            L2tpCmd::SessionGet => Ok(self.build_get()),
            _ => Err(invalid_input(
                "only session create, delete and get are supported",
            )),
        }
    }

    fn build_create(&self) -> Result<L2tpMessage, L2tpError> {
        let tunnel_id = self
            .tunnel_id
            .ok_or_else(|| invalid_input("tunnel_id is required"))?;
        let session_id = self
            .session_id
            .ok_or_else(|| invalid_input("session_id is required"))?;
        let peer_session_id = self
            .peer_session_id
            .ok_or_else(|| invalid_input("peer_session_id is required"))?;

        let peer_tunnel_id = self
            .peer_tunnel_id
            .unwrap_or_else(|| L2tpPeerTunnelId::new(0));
        let mut attributes = vec![
            L2tpAttribute::TunnelId(tunnel_id),
            L2tpAttribute::PeerTunnelId(peer_tunnel_id),
            L2tpAttribute::SessionId(session_id),
            L2tpAttribute::PeerSessionId(peer_session_id),
            L2tpAttribute::PwType(L2tpPwType::Eth),
            L2tpAttribute::L2SpecType(self.l2spec_type),
            L2tpAttribute::L2SpecLen(self.l2spec_len),
        ];

        if self.recv_seq {
            attributes.push(L2tpAttribute::RecvSeq(L2tpRecvSeq::Enabled));
        }
        if self.send_seq {
            attributes.push(L2tpAttribute::SendSeq(L2tpSendSeq::Enabled));
        }
        if let Some(timeout) = self.reorder_timeout {
            attributes.push(L2tpAttribute::RecvTimeout(timeout));
        }
        if let Some(cookie) = self.cookie {
            attributes.push(L2tpAttribute::Cookie(cookie));
        }
        if let Some(peer_cookie) = self.peer_cookie {
            attributes.push(L2tpAttribute::PeerCookie(peer_cookie));
        }
        if let Some(ifname) = self.ifname {
            attributes.push(L2tpAttribute::IfName(ifname));
        }

        let mut message = L2tpMessage::new(L2tpCmd::SessionCreate);
        message.attributes = attributes;
        Ok(message)
    }

    fn build_delete(&self) -> Result<L2tpMessage, L2tpError> {
        let tunnel_id = self
            .tunnel_id
            .ok_or_else(|| invalid_input("tunnel_id is required"))?;
        let session_id = self
            .session_id
            .ok_or_else(|| invalid_input("session_id is required"))?;
        let mut message = L2tpMessage::new(L2tpCmd::SessionDelete);
        message.attributes = vec![
            L2tpAttribute::TunnelId(tunnel_id),
            L2tpAttribute::SessionId(session_id),
        ];
        Ok(message)
    }

    fn build_get(&self) -> L2tpMessage {
        let mut message = L2tpMessage::new(L2tpCmd::SessionGet);
        if let Some(tunnel_id) = self.tunnel_id {
            message.attributes.push(L2tpAttribute::TunnelId(tunnel_id));
        }
        if let Some(session_id) = self.session_id {
            message
                .attributes
                .push(L2tpAttribute::SessionId(session_id));
        }
        message
    }
}

impl From<L2tpMessage> for L2tpSession {
    fn from(msg: L2tpMessage) -> Self {
        let mut ret = Self::default();
        for attr in msg.attributes {
            match attr {
                L2tpAttribute::TunnelId(v) => ret.tunnel_id = Some(v),
                L2tpAttribute::PeerTunnelId(v) => ret.peer_tunnel_id = Some(v),
                L2tpAttribute::SessionId(v) => ret.session_id = Some(v),
                L2tpAttribute::PeerSessionId(v) => {
                    ret.peer_session_id = Some(v)
                }
                L2tpAttribute::IfName(v) => ret.ifname = Some(v),
                L2tpAttribute::Cookie(v) if !v.is_empty() => {
                    ret.cookie = Some(v);
                }
                L2tpAttribute::PeerCookie(v) if !v.is_empty() => {
                    ret.peer_cookie = Some(v);
                }
                L2tpAttribute::RecvSeq(v) => ret.recv_seq = v.as_u8() != 0,
                L2tpAttribute::SendSeq(v) => ret.send_seq = v.as_u8() != 0,
                L2tpAttribute::RecvTimeout(v) if v != 0 => {
                    ret.reorder_timeout = Some(v)
                }
                L2tpAttribute::L2SpecType(v) => ret.l2spec_type = v,
                L2tpAttribute::L2SpecLen(v) => ret.l2spec_len = v,
                _ => log::debug!("Unsupported session L2tpAttribute {attr:?}"),
            }
        }
        ret
    }
}

fn invalid_input(msg: &str) -> L2tpError {
    L2tpError::invalid_input(msg)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use netlink_packet_l2tp::L2tpEncapType;
    use pretty_assertions::assert_eq;

    use super::*;

    fn l2tp_message(
        cmd: L2tpCmd,
        attributes: Vec<L2tpAttribute>,
    ) -> L2tpMessage {
        let mut message = L2tpMessage::new(cmd);
        message.attributes = attributes;
        message
    }

    #[test]
    fn build_ipv4_udp_tunnel() {
        let config = L2tpTunnel {
            peer_tunnel_id: Some(L2tpPeerTunnelId::new(2000)),
            local: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            local_udp_port: Some(1701),
            peer_udp_port: Some(1702),
            ..L2tpTunnel::new(1000)
        };

        assert_eq!(
            config.build(L2tpCmd::TunnelCreate).unwrap(),
            l2tp_message(
                L2tpCmd::TunnelCreate,
                vec![
                    L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                    L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                    L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                    L2tpAttribute::EncapType(L2tpEncapType::Udp),
                    L2tpAttribute::IpSaddr(Ipv4Addr::new(10, 0, 0, 1)),
                    L2tpAttribute::IpDaddr(Ipv4Addr::new(10, 0, 0, 2)),
                    L2tpAttribute::UdpSport(1701),
                    L2tpAttribute::UdpDport(1702),
                ],
            )
        );
    }

    #[test]
    fn build_ipv6_udp_tunnel_with_zero_checksums() {
        let config = L2tpTunnel {
            peer_tunnel_id: Some(L2tpPeerTunnelId::new(2000)),
            local: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            peer: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            local_udp_port: Some(1701),
            peer_udp_port: Some(1702),
            udp6_csum_tx: false,
            ..L2tpTunnel::new(1000)
        };

        assert_eq!(
            config.build(L2tpCmd::TunnelCreate).unwrap(),
            l2tp_message(
                L2tpCmd::TunnelCreate,
                vec![
                    L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                    L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                    L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                    L2tpAttribute::EncapType(L2tpEncapType::Udp),
                    L2tpAttribute::Ip6Saddr(Ipv6Addr::LOCALHOST),
                    L2tpAttribute::Ip6Daddr(Ipv6Addr::LOCALHOST),
                    L2tpAttribute::UdpSport(1701),
                    L2tpAttribute::UdpDport(1702),
                    L2tpAttribute::UdpZeroCsum6Tx,
                ],
            )
        );
    }

    #[test]
    fn build_ip_tunnel_has_no_udp_ports() {
        let config = L2tpTunnel {
            encap: Some(L2tpEncapType::Ip),
            peer_tunnel_id: Some(L2tpPeerTunnelId::new(2000)),
            local: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            ..L2tpTunnel::new(1000)
        };

        let message = config.build(L2tpCmd::TunnelCreate).unwrap();
        assert!(
            !message
                .attributes
                .iter()
                .any(|attr| matches!(attr, L2tpAttribute::UdpSport(_)))
        );
    }

    #[test]
    fn reject_udp_tunnel_without_ports() {
        let config = L2tpTunnel {
            peer_tunnel_id: Some(L2tpPeerTunnelId::new(2000)),
            local: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            peer: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            ..L2tpTunnel::new(1000)
        };
        assert!(config.build(L2tpCmd::TunnelCreate).is_err());
    }

    #[test]
    fn reject_mismatched_address_family() {
        let config = L2tpTunnel {
            peer_tunnel_id: Some(L2tpPeerTunnelId::new(2000)),
            local: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            peer: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            local_udp_port: Some(1701),
            peer_udp_port: Some(1702),
            ..L2tpTunnel::new(1000)
        };
        assert!(config.build(L2tpCmd::TunnelCreate).is_err());
    }

    #[test]
    fn build_tunnel_delete() {
        assert_eq!(
            L2tpTunnel::new(1000).build(L2tpCmd::TunnelDelete).unwrap(),
            l2tp_message(
                L2tpCmd::TunnelDelete,
                vec![L2tpAttribute::TunnelId(L2tpTunnelId::new(1000))],
            )
        );
    }

    #[test]
    fn build_session_create() {
        let config = L2tpSession {
            peer_session_id: Some(L2tpPeerSessionId::new(6)),
            ifname: Some(L2tpIfName::from_str_ref("l2tpeth0").unwrap()),
            ..L2tpSession::new(1000, 5)
        };

        assert_eq!(
            config.build(L2tpCmd::SessionCreate).unwrap(),
            l2tp_message(
                L2tpCmd::SessionCreate,
                vec![
                    L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                    L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(0)),
                    L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                    L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                    L2tpAttribute::PwType(L2tpPwType::Eth),
                    L2tpAttribute::L2SpecType(L2tpL2SpecType::Default),
                    L2tpAttribute::L2SpecLen(4),
                    L2tpAttribute::IfName(
                        L2tpIfName::from_str_ref("l2tpeth0").unwrap()
                    ),
                ],
            )
        );
    }

    #[test]
    fn build_session_with_typed_cookie_and_l2spec() {
        let config = L2tpSession {
            peer_session_id: Some(L2tpPeerSessionId::new(6)),
            cookie: Some(L2tpCookie::new([1, 2, 3, 4]).unwrap()),
            peer_cookie: Some(L2tpPeerCookie::new([5, 6, 7, 8]).unwrap()),
            l2spec_type: L2tpL2SpecType::None,
            ..L2tpSession::new(1000, 5)
        };

        assert_eq!(
            config.build(L2tpCmd::SessionCreate).unwrap(),
            l2tp_message(
                L2tpCmd::SessionCreate,
                vec![
                    L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                    L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(0)),
                    L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                    L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                    L2tpAttribute::PwType(L2tpPwType::Eth),
                    L2tpAttribute::L2SpecType(L2tpL2SpecType::None),
                    L2tpAttribute::L2SpecLen(4),
                    L2tpAttribute::Cookie(
                        L2tpCookie::new([1, 2, 3, 4]).unwrap()
                    ),
                    L2tpAttribute::PeerCookie(
                        L2tpPeerCookie::new([5, 6, 7, 8]).unwrap()
                    ),
                ],
            )
        );
    }

    #[test]
    fn build_session_delete() {
        assert_eq!(
            L2tpSession::new(1000, 5)
                .build(L2tpCmd::SessionDelete)
                .unwrap(),
            l2tp_message(
                L2tpCmd::SessionDelete,
                vec![
                    L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                    L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                ],
            )
        );
    }

    #[test]
    fn parse_tunnel_message() {
        let config = L2tpTunnel::from(l2tp_message(
            L2tpCmd::TunnelGet,
            vec![
                L2tpAttribute::ProtoVersion(L2tpProtoVersion::V3),
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::EncapType(L2tpEncapType::Udp),
                L2tpAttribute::IpSaddr(Ipv4Addr::new(127, 0, 0, 1)),
                L2tpAttribute::IpDaddr(Ipv4Addr::new(127, 0, 0, 2)),
                L2tpAttribute::UdpCsum(L2tpUdpCsum::Enabled),
                L2tpAttribute::UdpSport(1701),
                L2tpAttribute::UdpDport(1702),
            ],
        ));

        assert_eq!(
            config,
            L2tpTunnel {
                tunnel_id: Some(L2tpTunnelId::new(1000)),
                peer_tunnel_id: Some(L2tpPeerTunnelId::new(2000)),
                encap: Some(L2tpEncapType::Udp),
                local: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
                peer: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
                local_udp_port: Some(1701),
                peer_udp_port: Some(1702),
                udp_csum: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn parse_session_message() {
        let config = L2tpSession::from(l2tp_message(
            L2tpCmd::SessionGet,
            vec![
                L2tpAttribute::TunnelId(L2tpTunnelId::new(1000)),
                L2tpAttribute::PeerTunnelId(L2tpPeerTunnelId::new(2000)),
                L2tpAttribute::SessionId(L2tpSessionId::new(5)),
                L2tpAttribute::PeerSessionId(L2tpPeerSessionId::new(6)),
                L2tpAttribute::IfName(
                    L2tpIfName::from_str_ref("l2tpeth0").unwrap(),
                ),
                L2tpAttribute::RecvSeq(L2tpRecvSeq::Disabled),
                L2tpAttribute::SendSeq(L2tpSendSeq::Enabled),
            ],
        ));

        assert_eq!(
            config,
            L2tpSession {
                tunnel_id: Some(L2tpTunnelId::new(1000)),
                peer_tunnel_id: Some(L2tpPeerTunnelId::new(2000)),
                session_id: Some(L2tpSessionId::new(5)),
                peer_session_id: Some(L2tpPeerSessionId::new(6)),
                ifname: Some(L2tpIfName::from_str_ref("l2tpeth0").unwrap()),
                send_seq: true,
                ..Default::default()
            }
        );
    }
}
