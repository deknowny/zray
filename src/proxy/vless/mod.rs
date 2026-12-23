// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at
// https://mozilla.org/MPL/2.0/.
//
// Descends from a Rust port of Xray-core (https://github.com/XTLS/Xray-core). See NOTICE.

//! VLESS inbound and outbound services.
//!
//! VLESS carries user identity, destination metadata, and flows such as
//! `xtls-rprx-vision`. The bytes on the wire must stay
//! compatible with Xray.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use uuid::Uuid;

use crate::error::{Result, ZrayError};
use crate::io::{StreamIo, poll_drain};
use crate::net::{Destination, Host};
use crate::proxy::{AcceptContext, ConnectContext, InboundService, OutboundService};
use crate::session::{Datagram, Flow, Session, SessionMetadata, UserId};
use crate::transport::reality;

pub mod mux;
mod roster;
mod wire;
pub mod xudp;

pub use roster::{Admission, Member, Roster, RosterError};
pub use wire::{
    VLESS_VERSION, VlessAddons, VlessCommand, VlessRequestHeader, VlessRequestTarget,
    VlessResponseHeader, decode_request_header, decode_response_header, decode_udp_packet,
    encode_request_header, encode_response_header, encode_udp_packet, read_request_header,
    read_response_header, read_udp_packet, write_request_header, write_response_header,
    write_udp_packet,
};

pin_project_lite::pin_project! {
    /// VLESS outbound stream that removes the response header on first read.
    #[derive(Debug)]
    pub struct OutboundStream<S> {
        #[pin]
        inner: S,
        response: ResponseState,
        vision: Option<VisionState>,
        body_buffer: BytesMut,
        write_buffer: BytesMut,
    }
}

#[derive(Clone, Debug)]
enum ResponseState {
    Pending {
        raw: Vec<u8>,
        needed: ResponseNeeded,
    },
    Ready,
}

#[derive(Clone, Copy, Debug)]
enum ResponseNeeded {
    Prefix,
    Addons(usize),
}

#[derive(Clone, Debug)]
struct VisionState {
    user: UserId,
    write_prefix: bool,
    write_filter_packets: u8,
    read: VisionReadState,
}

#[derive(Clone, Debug)]
struct VisionReadState {
    raw: BytesMut,
    prefix_checked: bool,
    within_padding: bool,
}

const VISION_COMMAND_CONTINUE: u8 = 0x00;
const VISION_COMMAND_END: u8 = 0x01;
const VISION_COMMAND_DIRECT: u8 = 0x02;
const VISION_BLOCK_HEADER_LEN: usize = 5;

impl<S> OutboundStream<S> {
    /// Creates a stream that lazily consumes the VLESS response header.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            response: ResponseState::Pending {
                raw: Vec::with_capacity(2),
                needed: ResponseNeeded::Prefix,
            },
            vision: None,
            body_buffer: BytesMut::new(),
            write_buffer: BytesMut::new(),
        }
    }

    /// Creates a stream that lazily consumes the response header and applies
    /// Vision body framing.
    pub fn new_vision(inner: S, user: UserId) -> Self {
        Self {
            inner,
            response: ResponseState::Pending {
                raw: Vec::with_capacity(2),
                needed: ResponseNeeded::Prefix,
            },
            vision: Some(VisionState {
                user,
                write_prefix: true,
                write_filter_packets: 8,
                read: VisionReadState {
                    raw: BytesMut::new(),
                    prefix_checked: false,
                    within_padding: true,
                },
            }),
            body_buffer: BytesMut::new(),
            write_buffer: BytesMut::new(),
        }
    }

    /// Creates a stream that applies Vision body framing after the VLESS
    /// response header has already been handled by the caller.
    pub fn new_vision_body(inner: S, user: UserId) -> Self {
        Self {
            inner,
            response: ResponseState::Ready,
            vision: Some(VisionState {
                user,
                write_prefix: true,
                write_filter_packets: 8,
                read: VisionReadState {
                    raw: BytesMut::new(),
                    prefix_checked: false,
                    within_padding: true,
                },
            }),
            body_buffer: BytesMut::new(),
            write_buffer: BytesMut::new(),
        }
    }

    /// Returns the wrapped stream.
    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S> AsyncRead for OutboundStream<S>
where
    S: AsyncRead,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let mut this = self.project();
        loop {
            if !this.body_buffer.is_empty() {
                let copy_len = output.remaining().min(this.body_buffer.len());
                output.put_slice(&this.body_buffer[..copy_len]);
                this.body_buffer.advance(copy_len);
                return Poll::Ready(Ok(()));
            }

            match this.response {
                ResponseState::Ready => {
                    let Some(vision) = this.vision else {
                        return this.inner.poll_read(cx, output);
                    };
                    let mut chunk = [0; 16 * 1024 + 64];
                    let mut read = ReadBuf::new(&mut chunk);
                    match this.inner.as_mut().poll_read(cx, &mut read) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) if read.filled().is_empty() => {
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Ok(())) => {
                            vision.decode(read.filled(), this.body_buffer);
                        }
                    }
                }
                ResponseState::Pending { raw, needed } => {
                    let target_len = match needed {
                        ResponseNeeded::Prefix => 2,
                        ResponseNeeded::Addons(addons_len) => 2 + *addons_len,
                    };
                    while raw.len() < target_len {
                        let mut byte = [0; 1];
                        let mut read = ReadBuf::new(&mut byte);
                        match this.inner.as_mut().poll_read(cx, &mut read) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                            Poll::Ready(Ok(())) if read.filled().is_empty() => {
                                return Poll::Ready(Ok(()));
                            }
                            Poll::Ready(Ok(())) => raw.push(byte[0]),
                        }
                    }
                    match needed {
                        ResponseNeeded::Prefix => {
                            *needed = ResponseNeeded::Addons(raw[1] as usize);
                        }
                        ResponseNeeded::Addons(_) => {
                            if let Err(error) = decode_response_header(raw, VLESS_VERSION) {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    error,
                                )));
                            }
                            tracing::debug!(
                                header_len = raw.len(),
                                "vless response header consumed"
                            );
                            *this.response = ResponseState::Ready;
                        }
                    }
                }
            }
        }
    }
}

impl<S> AsyncWrite for OutboundStream<S>
where
    S: AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut this = self.project();
        let Some(vision) = this.vision.as_mut() else {
            return this.inner.poll_write(cx, input);
        };
        ready!(poll_drain(this.inner.as_mut(), cx, this.write_buffer))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let accepted = input.len().min(16 * 1024);
        vision.encode(&input[..accepted], this.write_buffer);
        // What the transport does not take now goes before the next write.
        if let Poll::Ready(Err(error)) = poll_drain(this.inner, cx, this.write_buffer) {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut this = self.project();
        ready!(poll_drain(this.inner.as_mut(), cx, this.write_buffer))?;
        this.inner.poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.project().inner.poll_shutdown(cx)
    }
}

impl VisionState {
    fn encode(&mut self, input: &[u8], output: &mut BytesMut) {
        if self.write_prefix {
            output.extend_from_slice(self.user.uuid.as_bytes());
            self.write_prefix = false;
        }
        if self.write_filter_packets == 0 {
            // The last block said so: only the data itself follows.
            output.extend_from_slice(input);
            return;
        }
        let command = if self.write_filter_packets > 1 {
            self.write_filter_packets -= 1;
            VISION_COMMAND_CONTINUE
        } else {
            self.write_filter_packets = 0;
            VISION_COMMAND_END
        };
        output.extend_from_slice(&[command, (input.len() >> 8) as u8, input.len() as u8, 0, 0]);
        output.extend_from_slice(input);
        tracing::debug!(payload_len = input.len(), "vless vision block encoded");
    }

    fn decode(&mut self, input: &[u8], output: &mut BytesMut) {
        self.read.raw.extend_from_slice(input);
        if !self.read.prefix_checked {
            if self.read.raw.len() < self.user.uuid.as_bytes().len() {
                return;
            }
            self.read.prefix_checked = true;
            if self.read.raw[..16] == *self.user.uuid.as_bytes() {
                self.read.raw.advance(16);
                self.read.within_padding = true;
            } else {
                output.extend_from_slice(&self.read.raw);
                self.read.raw.clear();
                self.read.within_padding = false;
                return;
            }
        }

        while self.read.within_padding {
            if self.read.raw.len() < VISION_BLOCK_HEADER_LEN {
                return;
            }
            let command = self.read.raw[0];
            let content_len = u16::from_be_bytes([self.read.raw[1], self.read.raw[2]]) as usize;
            let padding_len = u16::from_be_bytes([self.read.raw[3], self.read.raw[4]]) as usize;
            let block_len = VISION_BLOCK_HEADER_LEN + content_len + padding_len;
            if self.read.raw.len() < block_len {
                return;
            }
            self.read.raw.advance(VISION_BLOCK_HEADER_LEN);
            output.extend_from_slice(&self.read.raw[..content_len]);
            self.read.raw.advance(content_len + padding_len);
            match command {
                VISION_COMMAND_CONTINUE => {}
                VISION_COMMAND_END | VISION_COMMAND_DIRECT => {
                    self.read.within_padding = false;
                    if !self.read.raw.is_empty() {
                        output.extend_from_slice(&self.read.raw);
                        self.read.raw.clear();
                    }
                }
                other => {
                    tracing::warn!(command = other, "vless vision command is unsupported");
                    self.read.within_padding = false;
                }
            }
        }

        if !self.read.raw.is_empty() {
            output.extend_from_slice(&self.read.raw);
            self.read.raw.clear();
        }
    }
}

/// Builds a VLESS UDP request header for a datagram destination.
pub fn udp_request_header(
    user: UserId,
    addons: VlessAddons,
    datagram: &Datagram,
) -> Result<VlessRequestHeader> {
    if datagram.destination.network != crate::net::Network::Udp {
        tracing::warn!(
            network = ?datagram.destination.network,
            "vless datagram destination is not udp"
        );
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "datagram destination is not udp",
        });
    }

    Ok(VlessRequestHeader::new(
        user,
        addons,
        VlessRequestTarget::Destination(datagram.destination.clone()),
    ))
}

/// Encodes a datagram payload using VLESS UDP packet framing.
pub fn encode_datagram_payload(datagram: &Datagram) -> Result<bytes::BytesMut> {
    if datagram.destination.network != crate::net::Network::Udp {
        tracing::warn!(
            network = ?datagram.destination.network,
            "vless datagram destination is not udp"
        );
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "datagram destination is not udp",
        });
    }
    encode_udp_packet(&datagram.payload)
}

/// Decodes one VLESS UDP packet as a datagram for the supplied destination.
pub fn decode_datagram_payload(
    destination: Destination,
    input: &[u8],
) -> Result<(Datagram, usize)> {
    if destination.network != crate::net::Network::Udp {
        tracing::warn!(network = ?destination.network, "vless datagram destination is not udp");
        return Err(ZrayError::Protocol {
            protocol: "vless",
            reason: "datagram destination is not udp",
        });
    }
    let (payload, consumed) = decode_udp_packet(input)?;
    Ok((Datagram::new(destination, payload), consumed))
}

/// VLESS user entry after config normalization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct User {
    /// Xray-compatible UUID identity.
    pub id: UserId,
    /// Optional email label preserved for config compatibility.
    pub email: Option<String>,
    /// Optional flow, including `xtls-rprx-vision`.
    pub flow: Option<Flow>,
}

impl User {
    /// Creates a VLESS user from a UUID.
    pub const fn new(uuid: Uuid) -> Self {
        Self {
            id: UserId { uuid },
            email: None,
            flow: None,
        }
    }

    /// Creates a VLESS user from Xray config-facing string fields.
    pub fn from_xray_fields(id: &str, email: Option<String>, flow: &str) -> Result<Self> {
        let uuid = Uuid::parse_str(id).map_err(|_| ZrayError::Protocol {
            protocol: "vless",
            reason: "user id is invalid",
        })?;
        Ok(Self {
            id: UserId { uuid },
            email,
            flow: Flow::parse_xray(flow)?,
        })
    }
}

/// VLESS inbound settings.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InboundSettings {
    /// Accepted users.
    pub users: Vec<User>,
}

/// VLESS outbound settings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutboundSettings {
    /// User identity used when opening an upstream VLESS request.
    pub user: User,
    /// Default flow requested by this outbound.
    pub flow: Option<Flow>,
}

/// VLESS inbound protocol service.
#[derive(Clone, Debug)]
pub struct Inbound {
    settings: InboundSettings,
    roster: Roster<User>,
}

impl Inbound {
    /// Creates a VLESS inbound from typed settings. Fails when two users share a UUID or an e-mail.
    pub fn new(settings: InboundSettings) -> Result<Self> {
        let members = settings
            .users
            .iter()
            .map(|user| Member {
                id: user.id.uuid,
                email: user.email.clone().unwrap_or_default(),
                profile: user.clone(),
            })
            .collect();
        let roster = Roster::new(members).map_err(|error| {
            tracing::warn!(%error, "vless users are invalid");
            ZrayError::Protocol {
                protocol: "vless",
                reason: "two users share a UUID or an email",
            }
        })?;
        Ok(Self { settings, roster })
    }

    /// Returns the immutable settings snapshot used by this inbound.
    pub const fn settings(&self) -> &InboundSettings {
        &self.settings
    }

    /// Accepts a VLESS stream and writes the response header immediately.
    ///
    /// After a request header is decoded and accepted, the server sends
    /// `version || response_addons` before payload relay begins.
    pub async fn accept_with_response<S>(
        &self,
        mut stream: S,
        context: AcceptContext,
        response_addons: VlessAddons,
    ) -> Result<Session<S>>
    where
        S: StreamIo + 'static,
    {
        let (request, user) = self.read_accepted_request(&mut stream).await?;
        write_response_header(
            &mut stream,
            &VlessResponseHeader::new(request.version, response_addons),
        )
        .await?;
        Ok(self.session_from_request(stream, context, request, user))
    }

    async fn read_accepted_request<S>(&self, stream: &mut S) -> Result<(VlessRequestHeader, User)>
    where
        S: StreamIo,
    {
        let request = read_request_header(stream).await?;
        let Some(admission) = self.roster.admit(request.user.uuid.as_bytes()) else {
            tracing::warn!("vless user is rejected");
            return Err(ZrayError::Protocol {
                protocol: "vless",
                reason: "user is rejected",
            });
        };
        let user = admission.member.profile.clone();
        validate_request_flow(&user, &request)?;
        Ok((request, user))
    }

    fn session_from_request<S>(
        &self,
        stream: S,
        context: AcceptContext,
        request: VlessRequestHeader,
        user: User,
    ) -> Session<S> {
        let mut metadata = context
            .metadata
            .unwrap_or_else(|| SessionMetadata::new(request_destination(&request)));
        metadata.destination = request_destination(&request);
        metadata.network = metadata.destination.network;
        metadata.user = Some(user.id);
        metadata.flow = request.addons.flow;

        tracing::debug!(
            network = ?metadata.network,
            port = metadata.destination.port,
            "vless request accepted"
        );
        Session::new(stream, metadata)
    }
}

impl InboundService for Inbound {
    async fn accept<S>(&self, mut stream: S, context: AcceptContext) -> Result<Session<S>>
    where
        S: StreamIo + 'static,
    {
        let (request, user) = self.read_accepted_request(&mut stream).await?;
        Ok(self.session_from_request(stream, context, request, user))
    }
}

fn validate_request_flow(user: &User, request: &VlessRequestHeader) -> Result<()> {
    match request.addons.flow.as_ref() {
        Some(Flow::XtlsRprxVision) => {
            if user.flow.as_ref() != Some(&Flow::XtlsRprxVision) {
                tracing::warn!(
                    user_has_flow = user.flow.is_some(),
                    "vless vision flow is not allowed for user"
                );
                return Err(ZrayError::Protocol {
                    protocol: "vless",
                    reason: "vision flow is not allowed for user",
                });
            }
            if matches!(
                request.target,
                VlessRequestTarget::Destination(Destination {
                    network: crate::net::Network::Udp,
                    ..
                })
            ) {
                tracing::warn!(command = "udp", "vless vision flow does not support udp");
                return Err(ZrayError::Protocol {
                    protocol: "vless",
                    reason: "vision flow does not support udp",
                });
            }
        }
        Some(Flow::Unknown(_)) => {
            tracing::warn!(has_flow = true, "vless request flow is unknown");
            return Err(ZrayError::Protocol {
                protocol: "vless",
                reason: "request flow is unknown",
            });
        }
        None => {
            if user.flow.as_ref() == Some(&Flow::XtlsRprxVision)
                && matches!(
                    request.target,
                    VlessRequestTarget::Destination(Destination {
                        network: crate::net::Network::Tcp,
                        ..
                    }) | VlessRequestTarget::Mux
                )
            {
                tracing::warn!(
                    user_flow = "xtls-rprx-vision",
                    "vless vision user requires vision flow"
                );
                return Err(ZrayError::Protocol {
                    protocol: "vless",
                    reason: "vision user requires vision flow",
                });
            }
        }
    }
    Ok(())
}

fn request_destination(request: &VlessRequestHeader) -> Destination {
    match &request.target {
        VlessRequestTarget::Destination(destination) => destination.clone(),
        VlessRequestTarget::Mux => Destination::tcp(Host::Domain("v1.mux.cool".to_owned()), 0),
        VlessRequestTarget::Rvs => Destination::tcp(Host::Domain("v1.rvs.cool".to_owned()), 0),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::net::Network;

    const USER_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

    #[tokio::test]
    async fn accepts_vless_request_for_known_user() {
        let user = user(None);
        let inbound = Inbound::new(InboundSettings {
            users: vec![user.clone()],
        })
        .unwrap();
        let request = VlessRequestHeader::new(
            user.id.clone(),
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Domain("www.example.com".to_owned()),
                443,
            )),
        );
        let stream = stream_with_request(request).await;

        let session = inbound
            .accept(stream, AcceptContext { metadata: None })
            .await
            .unwrap();

        assert_eq!(session.metadata.user, Some(user.id));
        assert_eq!(session.metadata.network, Network::Tcp);
        assert_eq!(
            session.metadata.destination,
            Destination::tcp(Host::Domain("www.example.com".to_owned()), 443)
        );
    }

    #[tokio::test]
    async fn accepts_vless_request_and_writes_response_header() {
        let user = user(None);
        let inbound = Inbound::new(InboundSettings {
            users: vec![user.clone()],
        })
        .unwrap();
        let request = VlessRequestHeader::new(
            user.id.clone(),
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Domain("www.example.com".to_owned()),
                443,
            )),
        );
        let (mut client, server) = tokio::io::duplex(256);
        let client_task = tokio::spawn(async move {
            write_request_header(&mut client, &request).await.unwrap();
            let response = read_response_header(&mut client, VLESS_VERSION)
                .await
                .unwrap();
            client.write_all(b"payload").await.unwrap();
            client.shutdown().await.unwrap();
            response
        });

        let mut session = inbound
            .accept_with_response(
                server,
                AcceptContext { metadata: None },
                VlessAddons::default(),
            )
            .await
            .unwrap();
        let mut payload = Vec::new();
        session.stream.read_to_end(&mut payload).await.unwrap();
        let response = client_task.await.unwrap();

        assert_eq!(
            response,
            VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default())
        );
        assert_eq!(payload, b"payload");
        assert_eq!(session.metadata.user, Some(user.id));
    }

    #[tokio::test]
    async fn rejects_unknown_vless_user() {
        let inbound = Inbound::new(InboundSettings { users: Vec::new() }).unwrap();
        let request = VlessRequestHeader::new(
            user(None).id,
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Domain("www.example.com".to_owned()),
                443,
            )),
        );

        assert!(
            inbound
                .accept(
                    stream_with_request(request).await,
                    AcceptContext { metadata: None }
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn vision_sends_bare_data_after_its_last_block() {
        let (near, mut far) = tokio::io::duplex(4096);
        let user = user(None).id;
        let mut stream = OutboundStream::new_vision_body(near, user.clone());
        for number in 0..10 {
            stream.write_all(&[number; 3]).await.unwrap();
        }
        stream.shutdown().await.unwrap();
        let mut wire = Vec::new();
        far.read_to_end(&mut wire).await.unwrap();

        let mut expected = user.uuid.as_bytes().to_vec();
        for number in 0..8 {
            let command = u8::from(number == 7);
            expected.extend([command, 0, 3, 0, 0, number, number, number]);
        }
        expected.extend([8, 8, 8, 9, 9, 9]);
        assert_eq!(wire, expected);
    }

    #[tokio::test]
    async fn vision_loses_nothing_when_a_pending_write_grows() {
        let (near, far) = tokio::io::duplex(50);
        crate::io::growing_write::check(
            OutboundStream::new_vision_body(near, user(None).id),
            OutboundStream::new_vision_body(far, user(None).id),
            b"",
        )
        .await;
    }

    #[tokio::test]
    async fn accepts_vision_flow_for_vision_user() {
        let user = user(Some(Flow::XtlsRprxVision));
        let inbound = Inbound::new(InboundSettings {
            users: vec![user.clone()],
        })
        .unwrap();
        let request = VlessRequestHeader::new(
            user.id.clone(),
            VlessAddons::vision(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Domain("www.example.com".to_owned()),
                443,
            )),
        );

        let session = inbound
            .accept(
                stream_with_request(request).await,
                AcceptContext { metadata: None },
            )
            .await
            .unwrap();

        assert_eq!(session.metadata.flow, Some(Flow::XtlsRprxVision));
    }

    #[tokio::test]
    async fn rejects_empty_flow_for_vision_tcp_user() {
        let user = user(Some(Flow::XtlsRprxVision));
        let inbound = Inbound::new(InboundSettings {
            users: vec![user.clone()],
        })
        .unwrap();
        let request = VlessRequestHeader::new(
            user.id,
            VlessAddons::default(),
            VlessRequestTarget::Destination(Destination::tcp(
                Host::Domain("www.example.com".to_owned()),
                443,
            )),
        );

        assert!(
            inbound
                .accept(
                    stream_with_request(request).await,
                    AcceptContext { metadata: None }
                )
                .await
                .is_err()
        );
    }

    #[test]
    fn builds_user_from_xray_fields() {
        let user = User::from_xray_fields(
            USER_ID,
            Some("user@example.com".to_owned()),
            "xtls-rprx-vision",
        )
        .unwrap();

        assert_eq!(user.id.uuid, Uuid::parse_str(USER_ID).unwrap());
        assert_eq!(user.email.as_deref(), Some("user@example.com"));
        assert_eq!(user.flow, Some(Flow::XtlsRprxVision));
    }

    async fn stream_with_request(request: VlessRequestHeader) -> tokio::io::DuplexStream {
        let encoded = encode_request_header(&request).unwrap();
        let (mut client, server) = tokio::io::duplex(128);
        tokio::spawn(async move {
            client.write_all(&encoded).await.unwrap();
            client.shutdown().await.unwrap();
        });
        server
    }

    fn user(flow: Option<Flow>) -> User {
        User {
            id: UserId {
                uuid: Uuid::parse_str(USER_ID).unwrap(),
            },
            email: Some("user@example.com".to_owned()),
            flow,
        }
    }
}

/// VLESS outbound protocol service.
#[derive(Clone, Debug)]
pub struct Outbound {
    settings: OutboundSettings,
    reality: Option<reality::Client>,
}

impl Outbound {
    /// Creates a VLESS outbound, optionally layered over REALITY.
    pub const fn new(settings: OutboundSettings, reality: Option<reality::Client>) -> Self {
        Self { settings, reality }
    }

    /// Returns the immutable settings snapshot used by this outbound.
    pub const fn settings(&self) -> &OutboundSettings {
        &self.settings
    }

    /// Returns REALITY client settings when this outbound uses REALITY.
    pub const fn reality(&self) -> Option<&reality::Client> {
        self.reality.as_ref()
    }

    /// Returns true when this outbound combines REALITY transport with Vision flow.
    pub fn is_reality_vision(&self) -> bool {
        self.reality.is_some()
            && self
                .settings
                .flow
                .as_ref()
                .or(self.settings.user.flow.as_ref())
                == Some(&Flow::XtlsRprxVision)
    }

    /// Validates the REALITY/Vision combination expected by Xray deployments.
    pub fn validate_reality_vision(&self) -> Result<()> {
        if self.reality.is_some() && !self.is_reality_vision() {
            tracing::warn!(
                has_reality = true,
                user_has_flow = self.settings.user.flow.is_some(),
                outbound_has_flow = self.settings.flow.is_some(),
                "vless reality outbound requires vision flow"
            );
            return Err(ZrayError::Protocol {
                protocol: "vless",
                reason: "reality outbound requires vision flow",
            });
        }
        Ok(())
    }

    /// Builds the VLESS request header used for an outbound destination.
    pub fn request_header(&self, destination: Destination) -> VlessRequestHeader {
        let flow = self
            .settings
            .flow
            .clone()
            .or_else(|| self.settings.user.flow.clone());
        let target = match &destination.host {
            Host::Domain(domain) if domain == "v1.mux.cool" => VlessRequestTarget::Mux,
            Host::Domain(domain) if domain == "v1.rvs.cool" => VlessRequestTarget::Rvs,
            _ => VlessRequestTarget::Destination(destination),
        };
        VlessRequestHeader::new(
            self.settings.user.id.clone(),
            VlessAddons::from_flow(flow),
            target,
        )
    }

    /// Writes the outbound VLESS request header to an established stream.
    pub async fn write_request<S>(&self, stream: &mut S, destination: Destination) -> Result<()>
    where
        S: StreamIo,
    {
        self.validate_reality_vision()?;
        let header = self.request_header(destination);
        write_request_header(stream, &header).await
    }

    /// Reads and validates a VLESS response header from an established stream.
    pub async fn read_response<S>(&self, stream: &mut S) -> Result<VlessResponseHeader>
    where
        S: StreamIo,
    {
        read_response_header(stream, VLESS_VERSION).await
    }

    /// Opens a VLESS request over an already connected stream.
    ///
    /// Runtime code owns dialing and transport wrapping. This method only writes
    /// the VLESS request header, validates the response header, and returns a
    /// generic session over the same stream.
    pub async fn connect_stream<S>(
        &self,
        mut stream: S,
        destination: Destination,
        context: ConnectContext,
    ) -> Result<Session<S>>
    where
        S: StreamIo + 'static,
    {
        self.validate_reality_vision()?;
        self.write_request(&mut stream, destination.clone()).await?;
        let response = self.read_response(&mut stream).await?;
        let mut metadata = context
            .metadata
            .unwrap_or_else(|| SessionMetadata::new(destination.clone()));
        metadata.destination = destination;
        metadata.network = metadata.destination.network;
        metadata.user = Some(self.settings.user.id.clone());
        metadata.flow = response.addons.flow;
        tracing::debug!(
            network = ?metadata.network,
            port = metadata.destination.port,
            "vless stream connected"
        );
        Ok(Session::new(stream, metadata))
    }

    /// Opens a VLESS request and defers response header consumption until the
    /// first downstream read.
    pub async fn connect_stream_lazy<S>(
        &self,
        mut stream: S,
        destination: Destination,
        context: ConnectContext,
    ) -> Result<Session<OutboundStream<S>>>
    where
        S: StreamIo + 'static,
    {
        self.validate_reality_vision()?;
        self.write_request(&mut stream, destination.clone()).await?;
        stream
            .flush()
            .await
            .map_err(|source| ZrayError::io("vless request flush", source))?;
        let mut metadata = context
            .metadata
            .unwrap_or_else(|| SessionMetadata::new(destination.clone()));
        metadata.destination = destination;
        metadata.network = metadata.destination.network;
        metadata.user = Some(self.settings.user.id.clone());
        metadata.flow = self
            .settings
            .flow
            .clone()
            .or_else(|| self.settings.user.flow.clone());
        tracing::debug!(
            network = ?metadata.network,
            port = metadata.destination.port,
            "vless stream opened"
        );
        let stream = if metadata.flow.as_ref() == Some(&Flow::XtlsRprxVision) {
            OutboundStream::new_vision(stream, self.settings.user.id.clone())
        } else {
            OutboundStream::new(stream)
        };
        Ok(Session::new(stream, metadata))
    }
}

impl OutboundService for Outbound {
    type Stream = tokio::net::TcpStream;

    async fn connect(
        &self,
        _destination: &Destination,
        _context: ConnectContext,
    ) -> Result<Session<Self::Stream>> {
        Err(ZrayError::unimplemented("proxy::vless::Outbound::connect"))
    }
}

#[cfg(test)]
mod outbound_tests {
    use bytes::Bytes;

    use super::*;

    const USER_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";

    #[test]
    fn builds_request_header_from_settings() {
        let user = user(Some(Flow::XtlsRprxVision));
        let outbound = Outbound::new(
            OutboundSettings {
                user: user.clone(),
                flow: None,
            },
            None,
        );
        let destination = Destination::tcp(Host::Domain("www.example.com".to_owned()), 443);

        let header = outbound.request_header(destination.clone());

        assert_eq!(header.user, user.id);
        assert_eq!(header.addons, VlessAddons::vision());
        assert_eq!(header.target, VlessRequestTarget::Destination(destination));
    }

    #[tokio::test]
    async fn writes_request_and_reads_response() {
        let user = user(None);
        let outbound = Outbound::new(
            OutboundSettings {
                user: user.clone(),
                flow: None,
            },
            None,
        );
        let destination = Destination::tcp(Host::Domain("www.example.com".to_owned()), 443);
        let (mut client, mut server) = tokio::io::duplex(256);

        let client_task = tokio::spawn(async move {
            outbound
                .write_request(&mut client, destination)
                .await
                .unwrap();
            outbound.read_response(&mut client).await.unwrap()
        });

        let request = read_request_header(&mut server).await.unwrap();
        assert_eq!(request.user, user.id);
        write_response_header(
            &mut server,
            &VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default()),
        )
        .await
        .unwrap();

        let response = client_task.await.unwrap();
        assert_eq!(
            response,
            VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default())
        );
    }

    #[tokio::test]
    async fn connects_over_existing_stream() {
        let user = user(Some(Flow::XtlsRprxVision));
        let outbound = Outbound::new(
            OutboundSettings {
                user: user.clone(),
                flow: None,
            },
            None,
        );
        let destination = Destination::tcp(Host::Domain("www.example.com".to_owned()), 443);
        let (client, mut server) = tokio::io::duplex(256);

        let server_task = tokio::spawn(async move {
            let request = read_request_header(&mut server).await.unwrap();
            assert_eq!(request.user, user.id);
            assert_eq!(request.addons, VlessAddons::vision());
            write_response_header(
                &mut server,
                &VlessResponseHeader::new(VLESS_VERSION, VlessAddons::default()),
            )
            .await
            .unwrap();
        });

        let session = outbound
            .connect_stream(
                client,
                destination.clone(),
                ConnectContext { metadata: None },
            )
            .await
            .unwrap();

        assert_eq!(session.metadata.destination, destination);
        assert_eq!(
            session.metadata.user,
            Some(outbound.settings.user.id.clone())
        );
        assert_eq!(session.metadata.flow, None);
        server_task.await.unwrap();
    }

    #[test]
    fn bridges_datagram_to_vless_udp_frame() {
        let user = user(None).id;
        let datagram = Datagram::new(
            Destination::udp(Host::Domain("dns.example".to_owned()), 53),
            Bytes::from_static(b"query"),
        );

        let header = udp_request_header(user.clone(), VlessAddons::default(), &datagram).unwrap();
        let encoded_payload = encode_datagram_payload(&datagram).unwrap();
        let (decoded, consumed) =
            decode_datagram_payload(datagram.destination.clone(), &encoded_payload).unwrap();

        assert_eq!(header.user, user);
        assert_eq!(
            header.target,
            VlessRequestTarget::Destination(datagram.destination.clone())
        );
        assert_eq!(decoded, datagram);
        assert_eq!(consumed, encoded_payload.len());
    }

    #[test]
    fn rejects_tcp_datagram_bridge_destination() {
        let datagram = Datagram::new(
            Destination::tcp(Host::Domain("example.com".to_owned()), 443),
            Bytes::from_static(b"payload"),
        );

        assert!(udp_request_header(user(None).id, VlessAddons::default(), &datagram).is_err());
        assert!(encode_datagram_payload(&datagram).is_err());
    }

    #[test]
    fn validates_reality_vision_outbound() {
        let user = user(Some(Flow::XtlsRprxVision));
        let outbound = Outbound::new(
            OutboundSettings { user, flow: None },
            Some(reality::Client::new(reality_client_settings())),
        );

        assert!(outbound.is_reality_vision());
        assert!(outbound.validate_reality_vision().is_ok());
    }

    #[test]
    fn rejects_reality_outbound_without_vision_flow() {
        let outbound = Outbound::new(
            OutboundSettings {
                user: user(None),
                flow: None,
            },
            Some(reality::Client::new(reality_client_settings())),
        );

        assert!(matches!(
            outbound.validate_reality_vision(),
            Err(ZrayError::Protocol {
                protocol: "vless",
                reason: "reality outbound requires vision flow"
            })
        ));
    }

    fn user(flow: Option<Flow>) -> User {
        User {
            id: UserId {
                uuid: Uuid::parse_str(USER_ID).unwrap(),
            },
            email: Some("user@example.com".to_owned()),
            flow,
        }
    }

    fn reality_client_settings() -> reality::ClientSettings {
        reality::ClientSettings {
            server_name: "www.example.com".to_owned(),
            public_key: reality::PublicKeyBytes::from_base64_url(
                "7Q9CMmKH5NE-gDEZc6ddoR6hpm4vsd7qn5Pk8bP2YjQ",
            )
            .unwrap(),
            short_id: Some(reality::ShortId::from_hex("5eed0f1a2b3c4d6e").unwrap()),
            fingerprint: Some("chrome".to_owned()),
            spider_x: Some("/".to_owned()),
        }
    }
}
