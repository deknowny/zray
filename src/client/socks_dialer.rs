//! Reaches proxy servers through a SOCKS5 server: how tests put a filter in between.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zray_outbound::{BoxFuture, Dialer, Host, Target};

/// A dialer behind a SOCKS5 server (RFC 1928, password by RFC 1929). TCP only. Names are
/// resolved by the server.
#[derive(Clone)]
pub struct SocksDialer {
    pub server: SocketAddr,
    pub credentials: Option<(String, String)>,
}

impl fmt::Debug for SocksDialer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksDialer")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl SocksDialer {
    async fn open(&self, target: &Target) -> io::Result<TcpStream> {
        let mut stream = TcpStream::connect(self.server).await?;
        stream.set_nodelay(true)?;
        let method = if self.credentials.is_some() { 2 } else { 0 };
        stream.write_all(&[5, 1, method]).await?;
        let mut answer = [0; 2];
        stream.read_exact(&mut answer).await?;
        if answer != [5, method] {
            return Err(io::Error::other("socks: authentication method refused"));
        }
        if let Some((user, password)) = &self.credentials {
            let mut request = vec![1];
            for part in [user, password] {
                request.push(length_byte(part)?);
                request.extend_from_slice(part.as_bytes());
            }
            stream.write_all(&request).await?;
            stream.read_exact(&mut answer).await?;
            if answer[1] != 0 {
                return Err(io::Error::other("socks: wrong password"));
            }
        }
        let mut request = vec![5, 1, 0];
        match &target.host {
            Host::Ip(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Host::Domain(name) => {
                request.extend_from_slice(&[3, length_byte(name)?]);
                request.extend_from_slice(name.as_bytes());
            }
        }
        request.extend_from_slice(&target.port.to_be_bytes());
        stream.write_all(&request).await?;
        let mut head = [0; 4];
        stream.read_exact(&mut head).await?;
        match head[1] {
            0 => {}
            4 => return Err(io::ErrorKind::HostUnreachable.into()),
            5 => return Err(io::ErrorKind::ConnectionRefused.into()),
            code => return Err(io::Error::other(format!("socks: refused with code {code}"))),
        }
        let address_len = match head[3] {
            1 => 4,
            4 => 16,
            3 => usize::from(stream.read_u8().await?),
            _ => return Err(io::Error::other("socks: malformed answer")),
        };
        let mut bound = [0; 257];
        stream.read_exact(&mut bound[..address_len + 2]).await?;
        Ok(stream)
    }
}

fn length_byte(text: &str) -> io::Result<u8> {
    u8::try_from(text.len()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

impl Dialer for SocksDialer {
    fn resolve<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async {
            Err(io::Error::other(
                "names are resolved behind the socks server",
            ))
        })
    }

    fn connect(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move { self.open(&address.into()).await })
    }

    fn connect_by_name<'a>(
        &'a self,
        server: &'a Target,
    ) -> Option<BoxFuture<'a, io::Result<TcpStream>>> {
        Some(Box::pin(self.open(server)))
    }

    fn bind_udp(&self, _peer: IpAddr) -> io::Result<std::net::UdpSocket> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
