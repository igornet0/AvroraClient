use std::future::Future;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use avrora_proto::{
    ControlMsg, ControlTransport, ProtoError, SessionCred, SessionManager, read_msg, write_msg,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub struct ConnectOpts {
    pub host: String,
    pub port: u16,
    pub home: PathBuf,
    pub tofu: bool,
    /// When set with TOFU, reject servers whose cert fingerprint does not match.
    pub expected_fingerprint: Option<String>,
}

pub struct ControlClient {
    host: String,
    port: u16,
    tls: Arc<rustls::ClientConfig>,
    session: Option<SessionCred>,
    last_server_fp: Arc<Mutex<Option<String>>>,
}

impl ControlClient {
    pub fn connect_config(cfg: &ConnectOpts) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        if cfg.tofu {
            let seen = Arc::new(Mutex::new(None));
            let verifier = Arc::new(TofuVerifier {
                seen: seen.clone(),
                expected: cfg.expected_fingerprint.clone(),
            });
            let mut rustls_cfg =
                rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth();
            rustls_cfg.alpn_protocols = vec![b"avrora-control/1".to_vec()];
            Ok(Self {
                host: cfg.host.clone(),
                port: cfg.port,
                tls: Arc::new(rustls_cfg),
                session: None,
                last_server_fp: seen,
            })
        } else {
            let (rustls_cfg, seen) = mtls_config(&cfg.home)?;
            Ok(Self {
                host: cfg.host.clone(),
                port: cfg.port,
                tls: Arc::new(rustls_cfg),
                session: None,
                last_server_fp: seen,
            })
        }
    }

    pub fn last_fingerprint(&self) -> Option<String> {
        self.last_server_fp.lock().ok().and_then(|g| g.clone())
    }

    pub async fn roundtrip(&mut self, msg: ControlMsg) -> Result<ControlMsg, ProtoError> {
        let mut live = self.open().await?;
        live.request(msg).await
    }

    pub async fn open(&self) -> Result<LiveConn, ProtoError> {
        let addr = format!("{}:{}", self.host, self.port);
        let sock_addr = addr
            .to_socket_addrs()
            .map_err(|e| ProtoError::Io(e.to_string()))?
            .next()
            .ok_or_else(|| ProtoError::Io("resolve failed".into()))?;
        let tcp = TcpStream::connect(sock_addr)
            .await
            .map_err(|e| ProtoError::Io(e.to_string()))?;
        let name = server_name(&self.host)?;
        let connector = TlsConnector::from(self.tls.clone());
        let tls = connector
            .connect(name, tcp)
            .await
            .map_err(|e| ProtoError::Io(e.to_string()))?;
        if let Some(fp) = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| hex::encode(Sha256::digest(c.as_ref())))
        {
            if let Ok(mut g) = self.last_server_fp.lock() {
                *g = Some(fp);
            }
        }
        Ok(LiveConn { tls })
    }
}

pub struct LiveConn {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
}

impl LiveConn {
    pub async fn request(&mut self, msg: ControlMsg) -> Result<ControlMsg, ProtoError> {
        write_msg(&mut self.tls, &msg).await?;
        read_msg(&mut self.tls).await
    }
}

impl ControlTransport for ControlClient {
    fn request(
        &mut self,
        msg: ControlMsg,
    ) -> impl Future<Output = Result<ControlMsg, ProtoError>> + Send {
        self.roundtrip(msg)
    }
}

impl SessionManager for ControlClient {
    fn store(&mut self, cred: SessionCred) {
        self.session = Some(cred);
    }

    fn credential(&self) -> Option<&SessionCred> {
        self.session.as_ref()
    }
}

fn mtls_config(home: &Path) -> Result<(rustls::ClientConfig, Arc<Mutex<Option<String>>>), String> {
    let ca_pem = std::fs::read(home.join("certificates/ca.crt")).map_err(|e| e.to_string())?;
    let mut roots = RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut ca_pem.as_slice()) {
        roots
            .add(c.map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    }
    let cert_pem =
        std::fs::read(home.join("certificates/client.crt")).map_err(|e| e.to_string())?;
    let key_pem = std::fs::read(home.join("certificates/client.key")).map_err(|e| e.to_string())?;
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_pem.as_slice())
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_pem.as_slice())
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "client.key missing".to_string())?;
    let mut cfg = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)
        .map_err(|e| e.to_string())?;
    cfg.alpn_protocols = vec![b"avrora-control/1".to_vec()];
    Ok((cfg, Arc::new(Mutex::new(None))))
}

fn server_name(host: &str) -> Result<ServerName<'static>, ProtoError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else {
        ServerName::try_from(host.to_string()).map_err(|e| ProtoError::Protocol(e.to_string()))
    }
}

#[derive(Debug)]
struct TofuVerifier {
    seen: Arc<Mutex<Option<String>>>,
    expected: Option<String>,
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = hex::encode(Sha256::digest(end_entity.as_ref()));
        if let Some(exp) = &self.expected {
            if exp != &fp {
                return Err(rustls::Error::General("server fingerprint mismatch".into()));
            }
        }
        if let Ok(mut g) = self.seen.lock() {
            *g = Some(fp);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("tls1.2 disabled".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
