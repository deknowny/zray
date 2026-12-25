//! Runs the [`Handshake`] machine over a tokio stream.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::Error;
use crate::handshake::{Handshake, Moment};
use crate::rng::Os;
use crate::stream::TlsStream;

pub use crate::config::{ClientConfig, HelloMutator};

/// Runs the handshake over `io` to `server_name` (a DNS name, or an IP address: then no SNI
/// is sent and the verifier sees the address).
pub async fn connect<S>(
    mut io: S,
    server_name: &str,
    config: &ClientConfig,
) -> Result<TlsStream<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut handshake = Handshake::start(server_name, config, Moment::system(), &mut Os)?;
    io.write_all(&handshake.take_output()).await?;
    io.flush().await?;
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let read = io.read(&mut chunk).await?;
        if read == 0 {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the server closed during the TLS handshake",
            )));
        }
        let result = handshake.receive(&chunk[..read], Moment::system(), &mut Os);
        let output = handshake.take_output();
        if let Err(error) = result {
            // The alert, best effort.
            let _ = io.write_all(&output).await;
            let _ = io.flush().await;
            return Err(error);
        }
        if !output.is_empty() {
            io.write_all(&output).await?;
            io.flush().await?;
        }
        if let Some((incoming, parts)) = handshake.finish() {
            return Ok(TlsStream::new(io, incoming, parts));
        }
    }
}
