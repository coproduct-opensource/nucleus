//! Independent RFC 10024 check using ephemeral classical test credentials.
//! Separate from composite authentication. Never changes the production provider.
use super::hybrid::Hybrid;
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    crypto::CryptoProvider,
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

type ResultOf<T> = Result<T, Box<dyn std::error::Error>>;
const TIMEOUT: Duration = Duration::from_secs(5);

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Peer {
    fn wait_for<T>(&mut self, mut ready: impl FnMut() -> std::io::Result<T>) -> ResultOf<T> {
        let start = Instant::now();
        loop {
            match ready() {
                Ok(value) => return Ok(value),
                Err(e) if start.elapsed() >= TIMEOUT || self.0.try_wait()?.is_some() => {
                    return Err(e.into());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}
fn socket(stream: TcpStream) -> ResultOf<TcpStream> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    Ok(stream)
}
fn provider() -> Arc<CryptoProvider> {
    let mut p = nucleus_tls_provider::ring_provider();
    p.kx_groups = vec![&Hybrid];
    p.cipher_suites = vec![rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
    Arc::new(p)
}

#[test]
#[ignore = "requires OpenSSL with SecP384r1MLKEM1024 and loopback"]
fn both_roles() -> ResultOf<()> {
    let dir = tempfile::Builder::new().prefix("kx").tempdir_in("/tmp")?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let exe = std::env::var_os("OPENSSL").unwrap_or_else(|| "openssl".into());
    let command = |role: &str| {
        let mut c = Command::new(&exe);
        c.current_dir(dir.path()).args([
            role,
            "-tls1_3",
            "-groups",
            "SecP384r1MLKEM1024",
            "-ciphersuites",
            "TLS_AES_256_GCM_SHA384",
        ]);
        c
    };
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    std::fs::write(dir.path().join("cert.pem"), server.cert.pem())?;
    std::fs::write(
        dir.path().join("key.pem"),
        server.signing_key.serialize_pem(),
    )?;
    let versions = &[&rustls::version::TLS13];
    let mut roots = RootCertStore::empty();
    roots.add(server.cert.der().clone())?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut peer = Peer(
        command("s_server")
            .args(["-accept", "127.0.0.1:0"])
            .args([
                "-cert", "cert.pem", "-key", "key.pem", "-naccept", "1", "-rev",
            ])
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(dir.path().join("ready"))?)
            .spawn()?,
    );
    let address = peer.wait_for(|| {
        let log = std::fs::read_to_string(dir.path().join("ready"))?;
        log.lines()
            .find_map(|s| {
                s.strip_prefix("ACCEPT ")?
                    .parse::<std::net::SocketAddr>()
                    .ok()
            })
            .filter(|a| a.ip().is_loopback())
            .ok_or_else(|| std::io::ErrorKind::WouldBlock.into())
    })?;
    let connection = ClientConnection::new(Arc::new(config), "localhost".try_into()?)?;
    let mut stream = StreamOwned::new(
        connection,
        socket(TcpStream::connect_timeout(&address, TIMEOUT)?)?,
    );
    stream.write_all(b"client\n")?;
    stream.flush()?;
    let mut reply = [0u8; 7];
    stream.read_exact(&mut reply)?;
    assert_eq!(&reply, b"tneilc\n");
    assert_eq!(
        stream.conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::from(0x11ed_u16)
    );
    drop(stream);
    drop(peer);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(
            vec![server.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(server.signing_key.serialize_der()).into(),
        )?;
    let mut peer = Peer(
        command("s_client")
            .args(["-connect", &listener.local_addr()?.to_string(), "-quiet"])
            .args([
                "-CAfile",
                "cert.pem",
                "-verify_hostname",
                "localhost",
                "-verify_return_error",
                "-servername",
                "localhost",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?,
    );
    peer.0.stdin.as_mut().unwrap().write_all(b"server\n")?;
    let (stream, _) = peer.wait_for(|| listener.accept())?;
    let mut tls = StreamOwned::new(ServerConnection::new(Arc::new(config))?, socket(stream)?);
    let mut request = [0u8; 7];
    tls.read_exact(&mut request)?;
    assert_eq!(&request, b"server\n");
    assert_eq!(
        tls.conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::from(0x11ed_u16)
    );
    Ok(())
}
