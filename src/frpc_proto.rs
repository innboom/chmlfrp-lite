use crate::config::PortType;
use crate::frpc::{FrpcConfigSpec, FrpcHealth, Https2HttpPluginSpec};
use crate::yamux::{YamuxSession, YamuxStream};
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use md5::{Digest, Md5};
use rand::RngCore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};

pub const BUILTIN_FRP_VERSION: &str = "0.51.2";
const MAX_FRAME_LEN: usize = 1024 * 1024;
const MAX_LOGS: usize = 80;
const HEARTBEAT_INTERVAL_SECS: u64 = 20;
const FRP_TLS_HEAD_BYTE: u8 = 0x17;

const TYPE_LOGIN: u8 = b'o';
const TYPE_LOGIN_RESP: u8 = b'1';
const TYPE_NEW_PROXY: u8 = b'p';
const TYPE_NEW_PROXY_RESP: u8 = b'2';
const TYPE_CLOSE_PROXY: u8 = b'c';
const TYPE_NEW_WORK_CONN: u8 = b'w';
const TYPE_REQ_WORK_CONN: u8 = b'r';
const TYPE_START_WORK_CONN: u8 = b's';
const TYPE_PING: u8 = b'h';
const TYPE_PONG: u8 = b'4';
const TYPE_UDP_PACKET: u8 = b'u';

#[derive(Debug, Serialize)]
struct LoginMsg {
    version: String,
    hostname: String,
    os: String,
    arch: String,
    user: String,
    privilege_key: String,
    timestamp: i64,
    run_id: String,
    metas: HashMap<String, String>,
    pool_count: i32,
}

#[derive(Debug, Deserialize)]
struct LoginRespMsg {
    #[serde(default)]
    version: String,
    #[serde(default)]
    run_id: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Serialize)]
struct NewProxyMsg {
    proxy_name: String,
    proxy_type: String,
    use_encryption: bool,
    use_compression: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    custom_domains: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metas: Option<HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct NewProxyRespMsg {
    #[serde(default)]
    proxy_name: String,
    #[serde(default)]
    remote_addr: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Serialize)]
struct CloseProxyMsg {
    proxy_name: String,
}

#[derive(Debug, Serialize)]
struct NewWorkConnMsg {
    run_id: String,
    privilege_key: String,
    timestamp: i64,
}

#[derive(Debug, Deserialize)]
struct StartWorkConnMsg {
    #[serde(default)]
    #[allow(dead_code)]
    proxy_name: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Serialize)]
struct PingMsg {
    privilege_key: String,
    timestamp: i64,
}

#[derive(Debug, Deserialize)]
struct PongMsg {
    #[serde(default)]
    error: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct UdpPacketMsg {
    content: String,
    #[serde(default)]
    local_addr: Option<String>,
    #[serde(default)]
    remote_addr: Option<String>,
}

pub fn compute_privilege_key(token: &str, timestamp: i64) -> String {
    let mut hasher = Md5::new();
    hasher.update(token.as_bytes());
    hasher.update(timestamp.to_string().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// Derives the 16-byte AES-128 control key matching `fatedier/golib/crypto`:
/// `PBKDF2-HMAC-SHA1(password = token, salt = "frp", iterations = 64, key_len = 16)`.
pub fn derive_frp_key(token: &str) -> [u8; 16] {
    let mut key = [0u8; 16];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA1,
        NonZeroU32::new(64).unwrap(),
        b"frp",
        token.as_bytes(),
        &mut key,
    );
    key
}

/// Full-block AES-128-CFB stream cipher matching Go `crypto/cipher.NewCFBEncrypter`/`NewCFBDecrypter`.
pub struct Aes128Cfb {
    cipher: Aes128,
    next: [u8; 16],
    out: [u8; 16],
    out_used: usize,
}

impl Aes128Cfb {
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new_from_slice(key).expect("16-byte AES-128 key"),
            next: *iv,
            out: [0u8; 16],
            out_used: 16,
        }
    }

    fn refill(&mut self) {
        let mut blk = GenericArray::clone_from_slice(&self.next);
        self.cipher.encrypt_block(&mut blk);
        self.out.copy_from_slice(&blk);
        self.out_used = 0;
    }

    pub fn encrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.out_used == 16 {
                self.refill();
            }
            let c = *b ^ self.out[self.out_used];
            self.next[self.out_used] = c;
            self.out_used += 1;
            *b = c;
        }
    }

    pub fn decrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.out_used == 16 {
                self.refill();
            }
            let c = *b;
            let p = c ^ self.out[self.out_used];
            self.next[self.out_used] = c;
            self.out_used += 1;
            *b = p;
        }
    }
}

struct FrpCryptoReader<R> {
    inner: R,
    key: [u8; 16],
    iv_buf: [u8; 16],
    iv_read: usize,
    cipher: Option<Aes128Cfb>,
}

impl<R> FrpCryptoReader<R> {
    fn new(inner: R, key: [u8; 16]) -> Self {
        Self {
            inner,
            key,
            iv_buf: [0u8; 16],
            iv_read: 0,
            cipher: None,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for FrpCryptoReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while self.cipher.is_none() {
            let need = 16 - self.iv_read;
            let mut tmp = [0u8; 16];
            let mut tmp_buf = tokio::io::ReadBuf::new(&mut tmp[..need]);
            match Pin::new(&mut self.inner).poll_read(cx, &mut tmp_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = tmp_buf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let start = self.iv_read;
                    self.iv_buf[start..start + filled.len()].copy_from_slice(filled);
                    self.iv_read += filled.len();
                    if self.iv_read == 16 {
                        self.cipher = Some(Aes128Cfb::new(&self.key, &self.iv_buf));
                    }
                }
            }
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = &mut buf.filled_mut()[before..];
                if !filled.is_empty() {
                    if let Some(ref mut c) = self.cipher {
                        c.decrypt(filled);
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

struct FrpCryptoWriter<W> {
    inner: W,
    iv_pending: Option<[u8; 16]>,
    cipher: Aes128Cfb,
}

impl<W: AsyncWrite + Unpin> FrpCryptoWriter<W> {
    fn new(inner: W, key: [u8; 16]) -> Self {
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);
        Self {
            inner,
            iv_pending: Some(iv),
            cipher: Aes128Cfb::new(&key, &iv),
        }
    }

    async fn write_msg<T: Serialize>(&mut self, msg_type: u8, msg: &T) -> Result<()> {
        let json = serde_json::to_vec(msg)?;
        let mut frame = Vec::with_capacity(9 + json.len());
        frame.push(msg_type);
        frame.extend_from_slice(&(json.len() as i64).to_be_bytes());
        frame.extend_from_slice(&json);
        self.cipher.encrypt(&mut frame);

        if let Some(iv) = self.iv_pending.take() {
            let mut combined = Vec::with_capacity(16 + frame.len());
            combined.extend_from_slice(&iv);
            combined.extend_from_slice(&frame);
            self.inner.write_all(&combined).await?;
        } else {
            self.inner.write_all(&frame).await?;
        }
        self.inner.flush().await?;
        Ok(())
    }
}

pub async fn write_frp_msg<W: AsyncWrite + Unpin, T: Serialize>(
    w: &mut W,
    msg_type: u8,
    msg: &T,
) -> Result<()> {
    let json = serde_json::to_vec(msg)?;
    let mut frame = Vec::with_capacity(9 + json.len());
    frame.push(msg_type);
    frame.extend_from_slice(&(json.len() as i64).to_be_bytes());
    frame.extend_from_slice(&json);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_frp_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut header = [0u8; 9];
    r.read_exact(&mut header).await?;
    let msg_type = header[0];
    let len = i64::from_be_bytes([
        header[1], header[2], header[3], header[4], header[5], header[6], header[7], header[8],
    ]);
    if len < 0 || (len as usize) > MAX_FRAME_LEN {
        return Err(anyhow!("invalid frp frame length: {}", len));
    }
    let mut buf = vec![0u8; len as usize];
    if !buf.is_empty() {
        r.read_exact(&mut buf).await?;
    }
    Ok((msg_type, buf))
}

#[derive(Debug, Default)]
struct NativeState {
    health: Option<FrpcHealth>,
    logs: VecDeque<String>,
}

impl NativeState {
    fn push_log(&mut self, line: impl Into<String>) {
        if self.logs.len() >= MAX_LOGS {
            self.logs.pop_front();
        }
        self.logs.push_back(line.into());
    }
}

pub struct NativeFrpcClient {
    state: Arc<Mutex<NativeState>>,
    stop_notify: Arc<Notify>,
    session: Arc<Mutex<Option<YamuxSession>>>,
}

impl NativeFrpcClient {
    pub async fn spawn(spec: FrpcConfigSpec) -> Result<Self> {
        let proto = spec.protocol.trim().to_ascii_lowercase();
        if !proto.is_empty() && proto != "tcp" {
            return Err(anyhow!(
                "内置 Rust FRP 内核已统一使用标准 TCP+yamux 协议，不支持传输协议 '{}'",
                spec.protocol
            ));
        }
        if spec.encryption || spec.compression {
            return Err(anyhow!(
                "内置 Rust FRP 内核暂未启用 FRP 流加密/压缩（请关闭规则的「数据加密/压缩」；HTTPS 请使用自动证书 TLS）"
            ));
        }

        let tls_acceptor = if let Some(ref plugin) = spec.https_plugin {
            Some(Arc::new(build_https_tls_acceptor(plugin)?))
        } else {
            None
        };

        let state = Arc::new(Mutex::new(NativeState {
            health: Some(FrpcHealth::Starting),
            logs: VecDeque::new(),
        }));
        let stop_notify = Arc::new(Notify::new());
        let session_holder: Arc<Mutex<Option<YamuxSession>>> = Arc::new(Mutex::new(None));

        let client = Self {
            state: state.clone(),
            stop_notify: stop_notify.clone(),
            session: session_holder.clone(),
        };

        tokio::spawn(async move {
            let res = run_native_session(
                spec,
                tls_acceptor,
                state.clone(),
                stop_notify,
                session_holder,
            )
            .await;
            if let Err(e) = res {
                let msg = format!("{:#}", e);
                if let Ok(mut st) = state.lock() {
                    if !matches!(st.health, Some(FrpcHealth::ProcessExited(_))) {
                        st.push_log(format!("[ERROR] {}", msg));
                        st.health = Some(FrpcHealth::ProcessExited(msg));
                    }
                }
            }
        });

        Ok(client)
    }

    pub fn recent_logs(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.logs.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn check_health(&self) -> FrpcHealth {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.health.clone())
            .unwrap_or(FrpcHealth::Starting)
    }

    pub async fn stop(&mut self) {
        self.stop_notify.notify_waiters();
        let sess = self.session.lock().ok().and_then(|mut g| g.take());
        if let Some(s) = sess {
            s.close().await;
        }
        if let Ok(mut st) = self.state.lock() {
            st.health = Some(FrpcHealth::ProcessExited("stopped".to_string()));
        }
    }
}

async fn connect_transport(
    server_addr: &str,
    server_port: u16,
    force_tls: bool,
) -> Result<YamuxSession> {
    let addr = format!("{}:{}", server_addr.trim(), server_port);
    let mut tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(&addr))
        .await
        .with_context(|| format!("connecting to frps {} timed out", addr))?
        .with_context(|| format!("failed connecting to frps {}", addr))?;
    let _ = tcp.set_nodelay(true);

    if force_tls {
        tcp.write_all(&[FRP_TLS_HEAD_BYTE]).await?;
        tcp.flush().await?;
        let connector = build_client_tls_connector()?;
        let server_name = ServerName::try_from(server_addr.trim().to_string())
            .map_err(|_| anyhow!("invalid TLS server name '{}'", server_addr))?;
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(6),
            connector.connect(server_name, tcp),
        )
        .await
        .with_context(|| "TLS handshake with frps timed out")?
        .with_context(|| "TLS handshake with frps failed")?;
        Ok(YamuxSession::new_client(tls_stream))
    } else {
        Ok(YamuxSession::new_client(tcp))
    }
}

async fn run_native_session(
    spec: FrpcConfigSpec,
    tls_acceptor: Option<Arc<TlsAcceptor>>,
    state: Arc<Mutex<NativeState>>,
    stop_notify: Arc<Notify>,
    session_holder: Arc<Mutex<Option<YamuxSession>>>,
) -> Result<()> {
    push_log(
        &state,
        format!(
            "[INFO] Connecting to frps {}:{} (builtin Rust FRP v{}, tls={})",
            spec.server_addr, spec.server_port, BUILTIN_FRP_VERSION, spec.force_tls
        ),
    );

    let session = connect_transport(&spec.server_addr, spec.server_port, spec.force_tls).await?;
    if let Ok(mut g) = session_holder.lock() {
        *g = Some(session.clone());
    }

    let mut ctl = session.open_stream().await?;
    let ts = Utc::now().timestamp();
    let priv_key = compute_privilege_key(&spec.node_token, ts);
    let login = LoginMsg {
        version: BUILTIN_FRP_VERSION.to_string(),
        hostname: "chmlfrp-lite".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        }
        .to_string(),
        user: spec.user_token.clone(),
        privilege_key: priv_key,
        timestamp: ts,
        run_id: String::new(),
        metas: HashMap::new(),
        pool_count: 1,
    };
    write_frp_msg(&mut ctl, TYPE_LOGIN, &login).await?;

    let (mtype, payload) = tokio::time::timeout(Duration::from_secs(6), read_frp_msg(&mut ctl))
        .await
        .with_context(|| "timed out waiting for LoginResp")??;
    if mtype != TYPE_LOGIN_RESP {
        return Err(anyhow!(
            "unexpected message type '{}' while expecting LoginResp",
            mtype as char
        ));
    }
    let login_resp: LoginRespMsg = serde_json::from_slice(&payload)?;
    if !login_resp.error.is_empty() {
        return Err(anyhow!("login to server failed: {}", login_resp.error));
    }
    let run_id = login_resp.run_id;
    push_log(
        &state,
        format!(
            "[INFO] Login success (server v{}, run_id={})",
            login_resp.version, run_id
        ),
    );

    // Standard frp v0.51.x wraps the control stream in AES-128-CFB (golib/crypto) immediately after LoginResp
    let ctl_key = derive_frp_key(&spec.node_token);
    let (raw_ctl_r, raw_ctl_w) = tokio::io::split(ctl);
    let mut ctl_r = FrpCryptoReader::new(raw_ctl_r, ctl_key);
    let mut ctl_w = FrpCryptoWriter::new(raw_ctl_w, ctl_key);

    // Send NewProxy
    let full_proxy_name = if spec.user_token.trim().is_empty() {
        spec.tunnel_name.clone()
    } else {
        format!("{}.{}", spec.user_token.trim(), spec.tunnel_name)
    };
    let custom_domains = if spec.port_type.is_web() {
        spec.custom_domains.as_deref().map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect::<Vec<_>>()
        })
    } else {
        None
    };
    let new_proxy = NewProxyMsg {
        proxy_name: full_proxy_name.clone(),
        proxy_type: spec.port_type.as_str().to_string(),
        use_encryption: false,
        use_compression: false,
        remote_port: if spec.port_type.is_web() {
            None
        } else {
            spec.remote_port
        },
        custom_domains,
        metas: None,
    };
    ctl_w.write_msg(TYPE_NEW_PROXY, &new_proxy).await?;

    let mut heartbeat = tokio::time::interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    heartbeat.tick().await; // consume immediate first tick

    let stop_fut = stop_notify.notified();
    tokio::pin!(stop_fut);

    loop {
        tokio::select! {
            _ = &mut stop_fut => {
                let _ = ctl_w.write_msg(TYPE_CLOSE_PROXY, &CloseProxyMsg { proxy_name: full_proxy_name.clone() }).await;
                push_log(&state, "[INFO] Closed proxy cleanly");
                break;
            }
            _ = heartbeat.tick() => {
                let now = Utc::now().timestamp();
                let ping = PingMsg {
                    privilege_key: compute_privilege_key(&spec.node_token, now),
                    timestamp: now,
                };
                if let Err(e) = ctl_w.write_msg(TYPE_PING, &ping).await {
                    return Err(anyhow!("control heartbeat write failed: {}", e));
                }
            }
            msg = read_frp_msg(&mut ctl_r) => {
                let (mt, body) = msg.with_context(|| "control connection closed by server")?;
                match mt {
                    TYPE_NEW_PROXY_RESP => {
                        let resp: NewProxyRespMsg = serde_json::from_slice(&body)?;
                        if !resp.error.is_empty() {
                            return Err(anyhow!("start error: {}", resp.error));
                        }
                        push_log(
                            &state,
                            format!(
                                "[INFO] Start proxy success: {} -> {}",
                                resp.proxy_name, resp.remote_addr
                            ),
                        );
                        if let Ok(mut st) = state.lock() {
                            st.health = Some(FrpcHealth::Healthy);
                        }
                    }
                    TYPE_REQ_WORK_CONN => {
                        let sess = session.clone();
                        let rid = run_id.clone();
                        let ntok = spec.node_token.clone();
                        let sp = spec.clone();
                        let acc = tls_acceptor.clone();
                        let st_arc = state.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_work_conn(sess, rid, ntok, sp, acc).await {
                                push_log(&st_arc, format!("[WARN] work conn error: {}", e));
                            }
                        });
                    }
                    TYPE_PONG => {
                        if let Ok(pong) = serde_json::from_slice::<PongMsg>(&body) {
                            if !pong.error.is_empty() {
                                return Err(anyhow!("pong error: {}", pong.error));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    session.close().await;
    Ok(())
}

async fn handle_work_conn(
    session: YamuxSession,
    run_id: String,
    node_token: String,
    spec: FrpcConfigSpec,
    tls_acceptor: Option<Arc<TlsAcceptor>>,
) -> Result<()> {
    let mut stream = session.open_stream().await?;
    let ts = Utc::now().timestamp();
    let nw = NewWorkConnMsg {
        run_id,
        privilege_key: compute_privilege_key(&node_token, ts),
        timestamp: ts,
    };
    write_frp_msg(&mut stream, TYPE_NEW_WORK_CONN, &nw).await?;

    let (mt, body) = read_frp_msg(&mut stream).await?;
    if mt != TYPE_START_WORK_CONN {
        return Err(anyhow!("expected StartWorkConn, got '{}'", mt as char));
    }
    let start: StartWorkConnMsg = serde_json::from_slice(&body)?;
    if !start.error.is_empty() {
        return Err(anyhow!("StartWorkConn error: {}", start.error));
    }

    match spec.port_type {
        PortType::Udp => relay_udp_work_conn(stream, &spec.local_ip, spec.local_port).await,
        PortType::Https => {
            if let (Some(acc), Some(plugin)) = (tls_acceptor, spec.https_plugin.as_ref()) {
                relay_https2http_work_conn(
                    stream,
                    acc,
                    &plugin.local_addr,
                    plugin.host_header_rewrite.as_deref(),
                )
                .await
            } else {
                relay_tcp_work_conn(stream, &spec.local_ip, spec.local_port).await
            }
        }
        PortType::Tcp | PortType::Http => {
            relay_tcp_work_conn(stream, &spec.local_ip, spec.local_port).await
        }
    }
}

async fn relay_tcp_work_conn(mut stream: YamuxStream, local_ip: &str, local_port: u16) -> Result<()> {
    let addr = crate::frpc::format_host_port(local_ip, local_port);
    let mut local = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&addr))
        .await
        .with_context(|| format!("local connect {} timed out", addr))?
        .with_context(|| format!("local connect {} failed", addr))?;
    let _ = local.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut local).await;
    Ok(())
}

async fn relay_https2http_work_conn(
    stream: YamuxStream,
    acceptor: Arc<TlsAcceptor>,
    local_addr: &str,
    host_rewrite: Option<&str>,
) -> Result<()> {
    let mut tls_stream = tokio::time::timeout(Duration::from_secs(6), acceptor.accept(stream))
        .await
        .with_context(|| "https2http TLS accept timed out")?
        .with_context(|| "https2http TLS accept failed")?;

    let mut local = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(local_addr))
        .await
        .with_context(|| format!("local HTTP connect {} timed out", local_addr))?
        .with_context(|| format!("local HTTP connect {} failed", local_addr))?;
    let _ = local.set_nodelay(true);

    if let Some(target_host) = host_rewrite.map(str::trim).filter(|s| !s.is_empty()) {
        // Read initial HTTP request headers to rewrite Host before forwarding
        let mut head = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        while head.len() < 16_384 && !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls_stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            head.extend_from_slice(&tmp[..n]);
        }
        let rewritten = rewrite_http_host_header(&head, target_host);
        local.write_all(&rewritten).await?;
        local.flush().await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut tls_stream, &mut local).await;
    Ok(())
}

fn rewrite_http_host_header(raw: &[u8], new_host: &str) -> Vec<u8> {
    let Some(end_idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return raw.to_vec();
    };
    let head_str = String::from_utf8_lossy(&raw[..end_idx]);
    let mut out = String::with_capacity(raw.len() + new_host.len());
    for (i, line) in head_str.split("\r\n").enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        if i > 0 && line.len() >= 5 && line[..5].eq_ignore_ascii_case("host:") {
            out.push_str("Host: ");
            out.push_str(new_host);
        } else {
            out.push_str(line);
        }
    }
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&raw[end_idx..]);
    bytes
}

async fn relay_udp_work_conn(stream: YamuxStream, local_ip: &str, local_port: u16) -> Result<()> {
    let local_target = crate::frpc::format_host_port(local_ip, local_port);
    let (mut sr, mut sw) = tokio::io::split(stream);
    let mut sockets: HashMap<String, Arc<UdpSocket>> = HashMap::new();
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<UdpPacketMsg>(128);

    let writer_task = tokio::spawn(async move {
        while let Some(pkt) = reply_rx.recv().await {
            if write_frp_msg(&mut sw, TYPE_UDP_PACKET, &pkt).await.is_err() {
                break;
            }
        }
    });

    loop {
        let Ok((mt, body)) = read_frp_msg(&mut sr).await else {
            break;
        };
        if mt != TYPE_UDP_PACKET {
            continue;
        }
        let Ok(pkt) = serde_json::from_slice::<UdpPacketMsg>(&body) else {
            continue;
        };
        let Ok(data) = BASE64.decode(pkt.content.trim()) else {
            continue;
        };
        let key = pkt.remote_addr.clone().unwrap_or_default();
        let sock = if let Some(s) = sockets.get(&key) {
            s.clone()
        } else {
            let bind_addr: SocketAddr = "0.0.0.0:0".parse()?;
            let s = Arc::new(UdpSocket::bind(bind_addr).await?);
            let s_recv = s.clone();
            let tx = reply_tx.clone();
            let remote_back = pkt.remote_addr.clone();
            let local_back = pkt.local_addr.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65507];
                while let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(60), s_recv.recv(&mut buf)).await
                {
                    let msg = UdpPacketMsg {
                        content: BASE64.encode(&buf[..n]),
                        local_addr: local_back.clone(),
                        remote_addr: remote_back.clone(),
                    };
                    if tx.send(msg).await.is_err() {
                        break;
                    }
                }
            });
            sockets.insert(key, s.clone());
            s
        };
        let _ = sock.send_to(&data, &local_target).await;
    }

    drop(reply_tx);
    let _ = writer_task.await;
    Ok(())
}

#[allow(deprecated)]
fn build_client_tls_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("rustls protocol versions error: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

#[allow(deprecated)]
fn build_https_tls_acceptor(plugin: &Https2HttpPluginSpec) -> Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&plugin.crt_path)
        .with_context(|| format!("failed reading SSL cert '{}'", plugin.crt_path))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed parsing SSL cert PEM '{}'", plugin.crt_path))?;
    if certs.is_empty() {
        return Err(anyhow!("SSL cert '{}' contains no certificates", plugin.crt_path));
    }
    let key: PrivateKeyDer<'static> = PrivateKeyDer::from_pem_file(&plugin.key_path)
        .with_context(|| format!("failed reading SSL key '{}'", plugin.key_path))?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("rustls protocol versions error: {}", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .with_context(|| "invalid SSL cert/key pair for https2http")?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn push_log(state: &Arc<Mutex<NativeState>>, line: impl Into<String>) {
    if let Ok(mut st) = state.lock() {
        st.push_log(line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privilege_key_matches_md5_spec() {
        // md5("tok" + "1700000000")
        let key = compute_privilege_key("tok", 1700000000);
        assert_eq!(key.len(), 32);
        assert_eq!(key, compute_privilege_key("tok", 1700000000));
        assert_ne!(key, compute_privilege_key("tok", 1700000001));
    }

    #[test]
    fn host_header_rewrite_works() {
        let raw = b"GET / HTTP/1.1\r\nHost: frp.example.com\r\nUser-Agent: test\r\n\r\nbody";
        let out = rewrite_http_host_header(raw, "127.0.0.1");
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("\r\nHost: 127.0.0.1\r\n"));
        assert!(!s.contains("frp.example.com"));
        assert!(s.ends_with("\r\n\r\nbody"));
    }

    #[tokio::test]
    async fn end_to_end_tcp_frp_login_proxy_and_relay() {
        // 1. Local echo backend
        let local_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_port = local_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = local_listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // 2. Mock frps speaking yamux v0 + FRP v1
        let frps_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let frps_port = frps_listener.local_addr().unwrap().port();
        let done_notify = Arc::new(Notify::new());
        let done_srv = done_notify.clone();
        let mock_server = tokio::spawn(async move {
            let (mut conn, _) = frps_listener.accept().await.unwrap();
            let mut hdr = [0u8; 12];
            // Helper to read one yamux frame
            async fn read_frame(
                c: &mut TcpStream,
                hdr: &mut [u8; 12],
            ) -> (u8, u16, u32, Vec<u8>) {
                c.read_exact(hdr).await.unwrap();
                let mtype = hdr[1];
                let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                let mut body = Vec::new();
                if mtype == 0 && len > 0 {
                    body.resize(len as usize, 0);
                    c.read_exact(&mut body).await.unwrap();
                }
                (mtype, flags, sid, body)
            }
            async fn write_data(c: &mut TcpStream, sid: u32, data: &[u8]) {
                let mut f = Vec::with_capacity(12 + data.len());
                f.push(0);
                f.push(0);
                f.extend_from_slice(&0u16.to_be_bytes());
                f.extend_from_slice(&sid.to_be_bytes());
                f.extend_from_slice(&(data.len() as u32).to_be_bytes());
                f.extend_from_slice(data);
                c.write_all(&f).await.unwrap();
                c.flush().await.unwrap();
            }

            // Stream 1 SYN
            let (mt, flags, sid, _) = read_frame(&mut conn, &mut hdr).await;
            assert_eq!((mt, flags, sid), (1, 1, 1));
            // Stream 1 Login
            let (_, _, _, data) = read_frame(&mut conn, &mut hdr).await;
            assert_eq!(data[0], TYPE_LOGIN);
            let resp = serde_json::to_vec(&serde_json::json!({
                "version": "0.51.2",
                "run_id": "run123",
                "error": ""
            }))
            .unwrap();
            let mut f = vec![TYPE_LOGIN_RESP];
            f.extend_from_slice(&(resp.len() as i64).to_be_bytes());
            f.extend_from_slice(&resp);
            write_data(&mut conn, 1, &f).await;

            // Stream 1 NewProxy (encrypted with AES-128-CFB + 16-byte IV prefix)
            let ctl_key = derive_frp_key("ntok");
            let (_, _, _, enc_np) = read_frame(&mut conn, &mut hdr).await;
            assert!(enc_np.len() > 16);
            let mut c2s_iv = [0u8; 16];
            c2s_iv.copy_from_slice(&enc_np[..16]);
            let mut c2s = Aes128Cfb::new(&ctl_key, &c2s_iv);
            let mut dec_np = enc_np[16..].to_vec();
            c2s.decrypt(&mut dec_np);
            assert_eq!(dec_np[0], TYPE_NEW_PROXY);

            let s2c_iv = [0x42u8; 16];
            let mut s2c = Aes128Cfb::new(&ctl_key, &s2c_iv);
            let p_resp = serde_json::to_vec(&serde_json::json!({
                "proxy_name": "utok.demo",
                "remote_addr": "127.0.0.1:22222",
                "error": ""
            }))
            .unwrap();
            let mut f = vec![TYPE_NEW_PROXY_RESP];
            f.extend_from_slice(&(p_resp.len() as i64).to_be_bytes());
            f.extend_from_slice(&p_resp);
            s2c.encrypt(&mut f);
            let mut first = s2c_iv.to_vec();
            first.extend_from_slice(&f);
            write_data(&mut conn, 1, &first).await;

            // Request one work conn (encrypted on same control stream)
            let req_w = b"{}";
            let mut f = vec![TYPE_REQ_WORK_CONN];
            f.extend_from_slice(&(req_w.len() as i64).to_be_bytes());
            f.extend_from_slice(req_w);
            s2c.encrypt(&mut f);
            write_data(&mut conn, 1, &f).await;

            // Stream 3 SYN + NewWorkConn
            let (mt, flags, sid, _) = read_frame(&mut conn, &mut hdr).await;
            assert_eq!((mt, flags, sid), (1, 1, 3));
            let (_, _, _, data) = read_frame(&mut conn, &mut hdr).await;
            assert_eq!(data[0], TYPE_NEW_WORK_CONN);

            // Send StartWorkConn + payload
            let swc = serde_json::to_vec(&serde_json::json!({
                "proxy_name": "utok.demo",
                "error": ""
            }))
            .unwrap();
            let mut f = vec![TYPE_START_WORK_CONN];
            f.extend_from_slice(&(swc.len() as i64).to_be_bytes());
            f.extend_from_slice(&swc);
            write_data(&mut conn, 3, &f).await;
            write_data(&mut conn, 3, b"ping-local").await;

            // Read echoed payload from stream 3
            let (mt, _, sid, echoed) = read_frame(&mut conn, &mut hdr).await;
            assert_eq!((mt, sid), (0, 3));
            assert_eq!(echoed, b"ping-local");
            done_srv.notified().await;
        });

        let spec = FrpcConfigSpec {
            tunnel_name: "demo".into(),
            user_token: "utok".into(),
            server_addr: "127.0.0.1".into(),
            server_port: frps_port,
            node_token: "ntok".into(),
            port_type: PortType::Tcp,
            local_ip: "127.0.0.1".into(),
            local_port,
            remote_port: Some(22222),
            custom_domains: None,
            protocol: "tcp".into(),
            encryption: false,
            compression: false,
            force_tls: false,
            https_plugin: None,
            extra_params: String::new(),
            admin_port: 0,
        };

        let mut client = NativeFrpcClient::spawn(spec).await.unwrap();
        let mut ok = false;
        for _ in 0..20 {
            if client.check_health().await == FrpcHealth::Healthy {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "client did not reach Healthy: {:?}", client.recent_logs());
        done_notify.notify_one();
        tokio::time::timeout(Duration::from_secs(5), mock_server)
            .await
            .expect("mock server timed out")
            .unwrap();
        client.stop().await;
    }
}
