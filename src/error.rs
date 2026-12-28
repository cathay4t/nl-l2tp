// SPDX-License-Identifier: MIT

use std::{fmt, io};

use genetlink::GenetlinkError;
use netlink_packet_core::{
    DecodeError, EncodeError, ErrorMessage, NetlinkMessage,
};
use netlink_packet_generic::GenlMessage;
use netlink_packet_l2tp::L2tpMessage;
use netlink_proto::NetlinkProtoError;

/// Kind of an [L2tpError].
///
/// This enum is `#[non_exhaustive]`, a `match` on it needs a wildcard arm.
/// Otherwise every new error kind would break the code of every user.
#[derive(Clone, Copy, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum ErrorKind {
    Bug,
    NetlinkError,
    DecodeError,
    EncodeError,
    IoError,
    /// Invalid input from the caller, e.g. missing required property.
    InvalidInput,
    /// The kernel denied the request, e.g. a duplicate tunnel.
    KernelError,
}

/// An error reported by the L2TP netlink layer.
///
/// `kind` and `msg` are the stable public view of the error. Other details,
/// such as the errno and the attached netlink message, are available through
/// [L2tpError::raw_os_error] and [L2tpError::netlink_message]. Underlying
/// failures are returned by [std::error::Error::source].
///
/// This struct is `#[non_exhaustive]`, it can not be built with a struct
/// literal outside of this crate. Use [L2tpError::new] or
/// [L2tpError::invalid_input] instead.
#[derive(Debug)]
#[non_exhaustive]
pub struct L2tpError {
    /// The kind of this error.
    pub kind: ErrorKind,
    /// Human-readable error message.
    pub msg: String,
    errno: Option<i32>,
    netlink_msg: Option<Box<NetlinkMessage<GenlMessage<L2tpMessage>>>>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl std::fmt::Display for L2tpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for L2tpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

impl From<GenetlinkError> for L2tpError {
    fn from(err: GenetlinkError) -> Self {
        Self::from_genetlink_error(err, None)
    }
}

impl L2tpError {
    /// Create an error with the given kind and message.
    pub fn new(kind: ErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: None,
            source: None,
        }
    }

    /// Create an invalid-input error from the given message.
    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput, msg)
    }

    /// Return the kind of this error.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Return the human-readable message of this error.
    pub fn message(&self) -> &str {
        &self.msg
    }

    /// Return the original OS error number when this error wraps one.
    pub fn raw_os_error(&self) -> Option<i32> {
        self.errno
    }

    /// Return the attached netlink request or unexpected reply, when present.
    pub fn netlink_message(
        &self,
    ) -> Option<&NetlinkMessage<GenlMessage<L2tpMessage>>> {
        self.netlink_msg.as_deref()
    }

    pub(crate) fn with_netlink_message(
        kind: ErrorKind,
        msg: impl Into<String>,
        netlink_msg: Option<NetlinkMessage<GenlMessage<L2tpMessage>>>,
    ) -> Self {
        Self {
            kind,
            msg: msg.into(),
            errno: None,
            netlink_msg: netlink_msg.map(Box::new),
            source: None,
        }
    }

    pub(crate) fn from_genetlink_error(
        err: GenetlinkError,
        request: Option<&NetlinkMessage<GenlMessage<L2tpMessage>>>,
    ) -> Self {
        match err {
            GenetlinkError::NetlinkError(err) => {
                Self::from_netlink_error(err, request)
            }
            GenetlinkError::DecodeError(err) => {
                Self::from_decode_error(err, request)
            }
            GenetlinkError::EncodeError(err) => {
                Self::from_encode_error(err, request)
            }
            GenetlinkError::ProtocolError(NetlinkProtoError::SocketIo(err)) => {
                Self::from_io_error(err, request)
            }
            GenetlinkError::ProtocolError(NetlinkProtoError::Decode(err)) => {
                Self::from_decode_error(err, request)
            }
            GenetlinkError::ProtocolError(NetlinkProtoError::Encode(err)) => {
                Self::from_encode_error(err, request)
            }
            err => {
                let msg = format!("Netlink request failed: {err}");
                Self {
                    kind: ErrorKind::NetlinkError,
                    msg,
                    errno: None,
                    netlink_msg: request.cloned().map(Box::new),
                    source: Some(Box::new(err)),
                }
            }
        }
    }

    pub(crate) fn from_netlink_error(
        mut err: ErrorMessage,
        request: Option<&NetlinkMessage<GenlMessage<L2tpMessage>>>,
    ) -> Self {
        let errno = (err.code != 0).then_some(err.code.saturating_abs());
        let msg = format!("Netlink error: {err}");
        err.original_request.clear();
        Self {
            kind: ErrorKind::KernelError,
            msg,
            errno,
            netlink_msg: request.cloned().map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    pub(crate) fn netlink_dump_error(
        code: i32,
        request: Option<&NetlinkMessage<GenlMessage<L2tpMessage>>>,
    ) -> Self {
        let errno = code.saturating_abs();
        let err = io::Error::from_raw_os_error(errno);
        let msg = format!("Netlink dump failed: {err}");
        Self {
            kind: ErrorKind::KernelError,
            msg,
            errno: Some(errno),
            netlink_msg: request.cloned().map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    pub(crate) fn unexpected_message(
        message: NetlinkMessage<GenlMessage<L2tpMessage>>,
    ) -> Self {
        let msg = format!("Received an unexpected message {message:?}");
        Self {
            kind: ErrorKind::Bug,
            msg,
            errno: None,
            netlink_msg: Some(Box::new(message)),
            source: None,
        }
    }

    fn from_io_error(
        err: io::Error,
        request: Option<&NetlinkMessage<GenlMessage<L2tpMessage>>>,
    ) -> Self {
        let msg = format!("Netlink I/O failed: {err}");
        Self {
            kind: ErrorKind::IoError,
            msg,
            errno: err.raw_os_error(),
            netlink_msg: request.cloned().map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    fn from_decode_error(
        err: DecodeError,
        request: Option<&NetlinkMessage<GenlMessage<L2tpMessage>>>,
    ) -> Self {
        let msg = format!("Failed to decode netlink packet: {err}");
        Self {
            kind: ErrorKind::DecodeError,
            msg,
            errno: None,
            netlink_msg: request.cloned().map(Box::new),
            source: Some(Box::new(err)),
        }
    }

    fn from_encode_error(
        err: EncodeError,
        request: Option<&NetlinkMessage<GenlMessage<L2tpMessage>>>,
    ) -> Self {
        let msg = format!("Failed to encode netlink packet: {err}");
        Self {
            kind: ErrorKind::EncodeError,
            msg,
            errno: None,
            netlink_msg: request.cloned().map(Box::new),
            source: Some(Box::new(err)),
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bug => "bug",
            Self::NetlinkError => "netlink_error",
            Self::DecodeError => "decode_error",
            Self::EncodeError => "encode_error",
            Self::IoError => "io_error",
            Self::InvalidInput => "invalid_input",
            Self::KernelError => "kernel_error",
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use netlink_packet_core::{NetlinkHeader, NetlinkPayload};
    use netlink_packet_l2tp::L2tpCmd;

    use super::*;

    fn request() -> NetlinkMessage<GenlMessage<L2tpMessage>> {
        NetlinkMessage::from(GenlMessage::from_payload(L2tpMessage::new(
            L2tpCmd::TunnelGet,
        )))
    }

    #[test]
    fn invalid_input_reports_kind_and_message() {
        let err = L2tpError::invalid_input("missing tunnel_id");

        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(err.msg, "missing tunnel_id");
        assert_eq!(err.message(), "missing tunnel_id");
        assert_eq!("invalid_input: missing tunnel_id", err.to_string());
        assert!(std::error::Error::source(&err).is_none());
    }

    #[test]
    fn netlink_error_preserves_code_and_request() {
        let mut error = ErrorMessage::default();
        error.code = -22;
        error.original_request = vec![0xAA; 16];
        let request = request();
        let err = L2tpError::from_netlink_error(error, Some(&request));

        assert_eq!(err.kind, ErrorKind::KernelError);
        assert_eq!(err.raw_os_error(), Some(22));
        assert_eq!(err.netlink_message(), Some(&request));
        assert!(err.msg.contains("Invalid argument"));

        let source = std::error::Error::source(&err)
            .expect("netlink error should expose its source");
        let error = source
            .downcast_ref::<ErrorMessage>()
            .expect("source should be the netlink error message");
        assert_eq!(error.code, -22);
        assert!(error.original_request.is_empty());
    }

    #[test]
    fn genetlink_socket_errors_use_io_error() {
        let err = L2tpError::from_genetlink_error(
            GenetlinkError::ProtocolError(NetlinkProtoError::SocketIo(
                io::Error::from_raw_os_error(13),
            )),
            None,
        );

        assert_eq!(err.kind, ErrorKind::IoError);
        assert_eq!(err.raw_os_error(), Some(13));
        assert!(std::error::Error::source(&err).is_some());
        assert!(err.msg.contains("Permission denied"));
    }

    #[test]
    fn decode_errors_expose_source() {
        let decode = DecodeError::new(
            netlink_packet_core::DecodeErrorKind::InvalidLength,
            "short",
        );
        let err = L2tpError::from_genetlink_error(
            GenetlinkError::DecodeError(decode.clone()),
            None,
        );

        assert_eq!(err.kind, ErrorKind::DecodeError);
        assert!(err.msg.contains("Failed to decode netlink packet"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn encode_errors_use_encode_error_kind() {
        let err = L2tpError::from_genetlink_error(
            GenetlinkError::EncodeError(EncodeError::too_large("attribute")),
            None,
        );

        assert_eq!(err.kind, ErrorKind::EncodeError);
        assert!(err.msg.contains("Failed to encode netlink packet"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn dump_error_preserves_code() {
        let request = request();
        let err = L2tpError::netlink_dump_error(-19, Some(&request));

        assert_eq!(err.kind, ErrorKind::KernelError);
        assert_eq!(err.raw_os_error(), Some(19));
        assert_eq!(err.netlink_message(), Some(&request));
        assert!(err.msg.contains("No such device"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn unexpected_message_is_exposed() {
        let message = NetlinkMessage::new(
            NetlinkHeader::default(),
            NetlinkPayload::Overrun(vec![1, 2, 3]),
        );
        let err = L2tpError::unexpected_message(message.clone());

        assert_eq!(err.kind, ErrorKind::Bug);
        assert_eq!(err.netlink_message(), Some(&message));
        assert!(err.msg.contains("unexpected message"));
    }
}
