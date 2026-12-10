//! Real local TCP round trip for workload HTTP adapters. No external route.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

pub(crate) fn round_trip() -> std::io::Result<()> {
    let timeout = Duration::from_secs(2);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut client = TcpStream::connect_timeout(&listener.local_addr()?, timeout)?;
    // A connected client can become visible to nonblocking accept a moment later.
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    let (mut server, _) = loop {
        match listener.accept() {
            Ok(peer) => break peer,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(error) => return Err(error),
        }
    };
    for stream in [&client, &server] {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
    }
    const MESSAGE: &[u8] = b"nucleus-loopback";
    let mut received = [0u8; MESSAGE.len()];
    client.write_all(MESSAGE)?;
    server.read_exact(&mut received)?;
    server.write_all(&received)?;
    client.read_exact(&mut received)?;
    if received != MESSAGE {
        return Err(std::io::Error::other("loopback payload changed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_real_local_connection_round_trips_the_payload() {
        super::round_trip().unwrap();
    }
}
