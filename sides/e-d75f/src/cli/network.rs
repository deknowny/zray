//! When the computer moves to another network. On a phone the application is told and says so; here
//! nobody is, so `zray run` asks the system whether the address its connections use is still good.

use std::fmt::Debug;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::net::TcpStream;
use zray_outbound::{BoxFuture, Dialer, SystemDialer};

/// What the system knows about the computer's own addresses.
pub(super) trait Addresses: Debug + Send {
    /// The address that packets to `peer` would be sent from; `None` without a route.
    fn towards(&self, peer: IpAddr) -> io::Result<Option<IpAddr>>;

    /// Whether the address still belongs to the computer.
    fn has(&self, own: IpAddr) -> bool;
}

/// Asks with UDP sockets: binding and connecting one sends nothing and does not block.
#[derive(Debug)]
struct SystemAddresses;

impl Addresses for SystemAddresses {
    fn towards(&self, peer: IpAddr) -> io::Result<Option<IpAddr>> {
        let any: IpAddr = match peer {
            IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let socket = UdpSocket::bind((any, 0))?;
        // Routes do not depend on the port.
        if socket.connect(SocketAddr::new(peer, 443)).is_err() {
            return Ok(None);
        }
        Ok(Some(socket.local_addr()?.ip()))
    }

    fn has(&self, own: IpAddr) -> bool {
        UdpSocket::bind((own, 0)).is_ok()
    }
}

/// The way of the last connection to the server.
#[derive(Clone, Copy, Debug)]
struct Way {
    peer: IpAddr,
    /// `None` while there is no route.
    own: Option<IpAddr>,
    /// The last one there was.
    last: Option<IpAddr>,
    /// The loss of the route was told, because the server can be reached over the other version.
    is_loss_told: bool,
}

#[derive(Debug)]
struct Network<A> {
    addresses: A,
    /// Only this way is watched: other addresses, of the other version of IP too, come and go
    /// without harm to the connections.
    way: Option<Way>,
    /// The server has a name, so maybe addresses of both versions of IP.
    has_name: bool,
    is_changed: bool,
}

impl<A: Addresses> Network<A> {
    const fn new(addresses: A) -> Self {
        Self {
            addresses,
            way: None,
            has_name: false,
            is_changed: false,
        }
    }

    /// Connections to `peer` are opened from now on.
    fn use_way(&mut self, peer: IpAddr) {
        // Older connections may have been opened before a change that nobody has noticed yet.
        self.look();
        if self.way.is_none_or(|way| way.peer != peer) {
            let own = self.addresses.towards(peer).unwrap_or_default();
            self.way = Some(Way {
                peer,
                own,
                last: own,
                is_loss_told: false,
            });
        }
    }

    fn look(&mut self) {
        let Some(way) = &mut self.way else {
            return;
        };
        // Without a socket nothing is known: out of descriptors, most likely.
        let Ok(now) = self.addresses.towards(way.peer) else {
            return;
        };
        if let (Some(before), Some(now)) = (way.own, now)
            && is_renewed(before, now)
            && self.addresses.has(before)
        {
            // Connections live on with the old one. It stays watched until it is gone.
            return;
        }
        if now.is_some() {
            // An address that was away and came back counts: the network may be another one
            // with the same addresses.
            self.is_changed |= now != way.own;
            way.last = now;
            way.is_loss_told = false;
        } else if self.has_name
            && !way.is_loss_told
            && way.last.is_none_or(|last| !self.addresses.has(last))
            && has_route(&self.addresses, other_version(way.peer))
        {
            // From a network with IPv6 to one without, for example.
            self.is_changed = true;
            way.is_loss_told = true;
        }
        // Any other loss does not count: there is nothing to open connections with.
        way.own = now;
    }

    /// Whether the network changed since the last call.
    fn take_change(&mut self) -> bool {
        self.look();
        std::mem::take(&mut self.is_changed)
    }
}

/// Some address behind the default route of the version of IP that `peer` does not have.
const fn other_version(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V4(_) => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(_) => IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    }
}

/// Link-local addresses do not lead anywhere: tunnels of the system have them all the time.
fn has_route(addresses: &impl Addresses, peer: IpAddr) -> bool {
    match addresses.towards(peer) {
        Ok(Some(IpAddr::V6(own))) => !own.is_unicast_link_local(),
        Ok(Some(IpAddr::V4(own))) => !own.is_link_local(),
        _ => false,
    }
}

/// Whether both are IPv6 addresses of one network (RFC 8981: the system replaces temporary
/// ones from time to time and keeps the old for the connections that use them).
fn is_renewed(before: IpAddr, now: IpAddr) -> bool {
    match (before, now) {
        (IpAddr::V6(before), IpAddr::V6(now)) => before.segments()[..4] == now.segments()[..4],
        _ => false,
    }
}

/// The system's sockets, and which way they go.
#[derive(Clone, Debug)]
pub(super) struct WatchingDialer(Arc<Mutex<Network<SystemAddresses>>>);

impl WatchingDialer {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Network::new(SystemAddresses))))
    }

    /// Whether the connections opened so far are probably dead since the last call, and new
    /// ones possible.
    pub fn take_change(&self) -> bool {
        self.with(Network::take_change)
    }

    fn with<T>(&self, action: impl FnOnce(&mut Network<SystemAddresses>) -> T) -> T {
        action(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Dialer for WatchingDialer {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        self.with(|network| network.has_name = true);
        SystemDialer.resolve(host)
    }

    fn connect(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            let stream = SystemDialer.connect(address).await?;
            self.with(|network| network.use_way(address.ip()));
            Ok(stream)
        })
    }

    fn bind_udp(&self, peer: IpAddr) -> io::Result<UdpSocket> {
        self.with(|network| network.use_way(peer));
        SystemDialer.bind_udp(peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    const SERVER6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 1));

    #[derive(Debug, Default)]
    struct Computer {
        v4: Option<IpAddr>,
        v6: Option<IpAddr>,
        /// Not used for new connections any more.
        old: Option<IpAddr>,
    }

    impl Addresses for Computer {
        fn towards(&self, peer: IpAddr) -> io::Result<Option<IpAddr>> {
            Ok(if peer.is_ipv4() { self.v4 } else { self.v6 })
        }

        fn has(&self, own: IpAddr) -> bool {
            [self.v4, self.v6, self.old].contains(&Some(own))
        }
    }

    fn v4(last: u8) -> Option<IpAddr> {
        Some(Ipv4Addr::new(192, 0, 2, last).into())
    }

    fn v6(network: u16, last: u16) -> Option<IpAddr> {
        Some(Ipv6Addr::new(0x2001, 0xdb8, 0, network, 0, 0, 0, last).into())
    }

    /// Which of the addresses are told, with a connection opened from the first.
    fn told(seen: &[Option<IpAddr>]) -> Vec<bool> {
        let mut network = Network::new(Computer::default());
        network.addresses.v4 = seen[0];
        network.use_way(SERVER);
        let mut look = |own: &Option<IpAddr>| {
            network.addresses.v4 = *own;
            network.take_change()
        };
        seen[1..].iter().map(&mut look).collect()
    }

    #[test]
    fn a_new_address_is_told_once() {
        assert_eq!(told(&[v4(1), v4(1), v4(1)]), [false, false]);
        assert_eq!(told(&[v4(1), v4(2), v4(2)]), [true, false]);
        // Away and back with the same address, then with another.
        let same = [v4(1), None, None, v4(1), v4(1)];
        assert_eq!(told(&same), [false, false, true, false]);
        let other = [v4(1), None, v4(2), v4(2)];
        assert_eq!(told(&other), [false, true, false]);
    }

    #[test]
    fn the_other_version_of_ip_does_not_matter() {
        let mut network = Network::new(Computer::default());
        network.addresses.v4 = v4(1);
        assert!(!network.take_change());
        network.use_way(SERVER);
        for own in [v6(1, 1), v6(1, 2), v6(2, 1), None] {
            network.addresses.v6 = own;
            assert!(!network.take_change());
        }
        // The next connection goes over IPv6.
        network.addresses.v6 = v6(1, 1);
        network.use_way(SERVER6);
        network.addresses.v4 = v4(2);
        assert!(!network.take_change());
        network.addresses.v6 = v6(2, 1);
        assert!(network.take_change());
    }

    #[test]
    fn a_renewed_ipv6_address_counts_when_the_old_one_is_gone() {
        let mut network = Network::new(Computer::default());
        network.addresses.v6 = v6(1, 1);
        network.use_way(SERVER6);
        network.addresses.v6 = v6(1, 2);
        network.addresses.old = v6(1, 1);
        assert!(!network.take_change());
        network.addresses.old = None;
        assert!(network.take_change());
        assert!(!network.take_change());
        // In another network the old address does not help even if it is still there.
        network.addresses.old = v6(1, 2);
        network.addresses.v6 = v6(2, 1);
        assert!(network.take_change());
    }

    #[test]
    fn a_network_without_the_used_version_of_ip_is_told_once() {
        for has_name in [true, false] {
            let mut network = Network::new(Computer::default());
            network.has_name = has_name;
            network.addresses.v6 = v6(1, 1);
            network.use_way(SERVER6);
            // Nothing at all for a while, then IPv4 only.
            network.addresses.v6 = None;
            assert!(!network.take_change());
            network.addresses.v4 = v4(1);
            assert_eq!(network.take_change(), has_name);
            assert!(!network.take_change());
        }
        // The route is gone and the address is not: the same network, most likely.
        let mut network = Network::new(Computer::default());
        network.has_name = true;
        network.addresses.v4 = v4(1);
        network.addresses.v6 = v6(1, 1);
        network.use_way(SERVER6);
        network.addresses.v6 = None;
        network.addresses.old = v6(1, 1);
        assert!(!network.take_change());
        network.addresses.old = None;
        assert!(network.take_change());
        // A tunnel's own address is no way out.
        let mut network = Network::new(Computer::default());
        network.has_name = true;
        network.addresses.v4 = v4(1);
        network.use_way(SERVER);
        network.addresses.v4 = None;
        network.addresses.v6 = Some("fe80::1".parse().unwrap());
        assert!(!network.take_change());
    }

    #[test]
    fn a_new_connection_does_not_hide_a_change() {
        let mut network = Network::new(Computer::default());
        network.addresses.v4 = v4(1);
        network.use_way(SERVER);
        network.addresses.v4 = v4(2);
        network.use_way(SERVER);
        assert!(network.take_change());
        assert!(!network.take_change());
    }

    #[test]
    fn the_system_knows_its_addresses() {
        let loopback = Ipv4Addr::LOCALHOST.into();
        assert_eq!(SystemAddresses.towards(loopback).unwrap(), Some(loopback));
        assert!(SystemAddresses.has(loopback));
        assert!(!SystemAddresses.has(SERVER));
    }
}
