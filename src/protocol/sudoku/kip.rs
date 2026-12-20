//! KIP 握手协议、X25519 临时密钥交换、重放保护、多表探测与 Early Handshake。

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    agreement::{self, EphemeralPrivateKey, UnparsedPublicKey},
    rand as aws_rand,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{
    codec::{ObfsStream, PureDecoder},
    ed25519::{derive_psk_directional_bases, derive_session_directional_bases},
    record::{AeadMethod, RecordStream},
    table::Table,
};

pub(crate) const KIP_MAGIC: &[u8; 3] = b"kip";
pub(crate) const KIP_HEADER_SIZE: usize = 6;
pub(crate) const KIP_MAX_PAYLOAD: usize = 64 * 1024;

pub(crate) const KIP_TYPE_CLIENT_HELLO: u8 = 0x01;
pub(crate) const KIP_TYPE_SERVER_HELLO: u8 = 0x02;
pub(crate) const KIP_TYPE_OPEN_TCP: u8 = 0x10;
pub(crate) const KIP_TYPE_START_MUX: u8 = 0x11;
pub(crate) const KIP_TYPE_START_UOT: u8 = 0x12;
pub(crate) const KIP_TYPE_KEEP_ALIVE: u8 = 0x14;

pub(crate) const KIP_FEAT_OPEN_TCP: u32 = 1 << 0;
pub(crate) const KIP_FEAT_MUX: u32 = 1 << 1;
pub(crate) const KIP_FEAT_UOT: u32 = 1 << 2;
pub(crate) const KIP_FEAT_KEEP_ALIVE: u32 = 1 << 4;
pub(crate) const KIP_FEAT_ALL: u32 =
    KIP_FEAT_OPEN_TCP | KIP_FEAT_MUX | KIP_FEAT_UOT | KIP_FEAT_KEEP_ALIVE;

pub(crate) const KIP_HANDSHAKE_SKEW_SECS: i64 = 60;
const REPLAY_TTL: Duration = Duration::from_secs(60);
const REPLAY_MAX_ENTRIES_PER_USER: usize = 4096;
const REPLAY_MAX_USERS: usize = 4096;
const MAX_PROBE_BYTES: usize = 64 * 1024;

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
pub(crate) struct KipMessage {
    pub(crate) msg_type: u8,
    pub(crate) payload: Vec<u8>,
}

pub(crate) async fn write_kip_message<W: AsyncWrite + Unpin>(
    w: &mut W,
    msg_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > KIP_MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "kip payload too large",
        ));
    }
    let mut buf = Vec::with_capacity(KIP_HEADER_SIZE + payload.len());
    buf.extend_from_slice(KIP_MAGIC);
    buf.push(msg_type);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    w.flush().await
}

pub(crate) async fn read_kip_message<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<KipMessage> {
    let mut hdr = [0u8; KIP_HEADER_SIZE];
    r.read_exact(&mut hdr).await?;
    if &hdr[..3] != KIP_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad kip magic"));
    }
    let msg_type = hdr[3];
    let n = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    let mut payload = vec![0u8; n];
    if n > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(KipMessage { msg_type, payload })
}

#[derive(Clone, Debug)]
pub(crate) struct ClientHello {
    pub(crate) timestamp: i64,
    pub(crate) user_hash: [u8; 8],
    pub(crate) nonce: [u8; 16],
    pub(crate) client_pub: [u8; 32],
    pub(crate) features: u32,
    pub(crate) table_hint: Option<u32>,
}

impl ClientHello {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(72);
        out.extend_from_slice(&(self.timestamp as u64).to_be_bytes());
        out.extend_from_slice(&self.user_hash);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.client_pub);
        out.extend_from_slice(&self.features.to_be_bytes());
        if let Some(hint) = self.table_hint {
            out.extend_from_slice(&hint.to_be_bytes());
        }
        out
    }

    pub(crate) fn decode(payload: &[u8]) -> io::Result<Self> {
        if payload.len() < 68 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kip client hello too short",
            ));
        }
        let timestamp = u64::from_be_bytes(
            payload[0..8]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ts"))?,
        ) as i64;
        let mut user_hash = [0u8; 8];
        user_hash.copy_from_slice(&payload[8..16]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&payload[16..32]);
        let mut client_pub = [0u8; 32];
        client_pub.copy_from_slice(&payload[32..64]);
        let features = u32::from_be_bytes(
            payload[64..68]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad feats"))?,
        );
        let table_hint = if payload.len() >= 72 {
            Some(u32::from_be_bytes(payload[68..72].try_into().map_err(
                |_| io::Error::new(io::ErrorKind::InvalidData, "bad hint"),
            )?))
        } else {
            None
        };
        Ok(Self {
            timestamp,
            user_hash,
            nonce,
            client_pub,
            features,
            table_hint,
        })
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ServerHello {
    pub(crate) nonce: [u8; 16],
    pub(crate) server_pub: [u8; 32],
    pub(crate) selected_feats: u32,
}

impl ServerHello {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(52);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.server_pub);
        out.extend_from_slice(&self.selected_feats.to_be_bytes());
        out
    }

    pub(crate) fn decode(payload: &[u8]) -> io::Result<Self> {
        if payload.len() != 52 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kip server hello bad len",
            ));
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&payload[0..16]);
        let mut server_pub = [0u8; 32];
        server_pub.copy_from_slice(&payload[16..48]);
        let selected_feats = u32::from_be_bytes(
            payload[48..52]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad feats"))?,
        );
        Ok(Self {
            nonce,
            server_pub,
            selected_feats,
        })
    }
}

struct NonceSet {
    entries: HashMap<[u8; 16], Instant>,
    last_prune: Instant,
    last_seen: Instant,
}

impl NonceSet {
    fn new(now: Instant) -> Self {
        Self {
            entries: HashMap::new(),
            last_prune: now,
            last_seen: now,
        }
    }

    fn prune_and_is_empty(&mut self, now: Instant) -> bool {
        self.entries.retain(|_, exp| now < *exp);
        self.last_prune = now;
        self.entries.is_empty()
    }

    fn allow(&mut self, nonce: [u8; 16], now: Instant) -> bool {
        self.last_seen = now;
        if now.duration_since(self.last_prune) > REPLAY_TTL / 2
            || self.entries.len() > REPLAY_MAX_ENTRIES_PER_USER
        {
            self.entries.retain(|_, exp| now < *exp);
            self.last_prune = now;
            while self.entries.len() > REPLAY_MAX_ENTRIES_PER_USER {
                if let Some(&k) = self.entries.keys().next() {
                    self.entries.remove(&k);
                } else {
                    break;
                }
            }
        }
        if let Some(&exp) = self.entries.get(&nonce)
            && now < exp
        {
            return false;
        }
        self.entries.insert(nonce, now + REPLAY_TTL);
        true
    }
}

struct ReplayMap {
    users: HashMap<[u8; 8], NonceSet>,
    last_prune: Instant,
}

impl Default for ReplayMap {
    fn default() -> Self {
        Self {
            users: HashMap::new(),
            last_prune: Instant::now(),
        }
    }
}

/// 按 `user_hash` 隔离的重放保护缓存（±60s 窗口，60s TTL，每用户上限 4096，最多 4096 用户）。
#[derive(Clone, Default)]
pub(crate) struct ReplayCache {
    inner: Arc<Mutex<ReplayMap>>,
}

impl ReplayCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn allow(&self, user_hash: [u8; 8], nonce: [u8; 16]) -> bool {
        let now = Instant::now();
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.duration_since(guard.last_prune) > REPLAY_TTL / 2 {
            guard.users.retain(|_, set| !set.prune_and_is_empty(now));
            guard.last_prune = now;
        }
        if !guard.users.contains_key(&user_hash) && guard.users.len() >= REPLAY_MAX_USERS {
            guard.users.retain(|_, set| !set.prune_and_is_empty(now));
            guard.last_prune = now;
            if guard.users.len() >= REPLAY_MAX_USERS
                && let Some((&oldest_key, _)) =
                    guard.users.iter().min_by_key(|(_, set)| set.last_seen)
            {
                guard.users.remove(&oldest_key);
            }
        }
        let set = guard
            .users
            .entry(user_hash)
            .or_insert_with(|| NonceSet::new(now));
        set.allow(nonce, now)
    }
}

fn generate_x25519() -> io::Result<(EphemeralPrivateKey, [u8; 32])> {
    let rng = aws_rand::SystemRandom::new();
    let priv_key = EphemeralPrivateKey::generate(&agreement::X25519, &rng)
        .map_err(|_| io::Error::other("x25519 keygen failed"))?;
    let pub_key = priv_key
        .compute_public_key()
        .map_err(|_| io::Error::other("x25519 pubkey failed"))?;
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(pub_key.as_ref());
    Ok((priv_key, pub_bytes))
}

fn x25519_agree(priv_key: EphemeralPrivateKey, peer_pub: &[u8; 32]) -> io::Result<Vec<u8>> {
    let peer = UnparsedPublicKey::new(&agreement::X25519, peer_pub);
    agreement::agree_ephemeral(
        priv_key,
        peer,
        io::Error::new(io::ErrorKind::InvalidData, "x25519 agree failed"),
        |shared| Ok(shared.to_vec()),
    )
}

pub(crate) fn resolve_client_hello_table(
    selected: &Arc<Table>,
    candidates: &[Arc<Table>],
    hello: &ClientHello,
) -> io::Result<Arc<Table>> {
    let Some(hint) = hello.table_hint else {
        return Ok(selected.clone());
    };
    if selected.hint() == hint {
        return Ok(selected.clone());
    }
    let Some(hinted) = candidates.iter().find(|t| t.hint() == hint) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown table hint: {hint}"),
        ));
    };
    if !hinted.same_pointer(selected) && !(hinted.is_ascii() && selected.is_ascii()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "table hint mismatches probed uplink table",
        ));
    }
    Ok(hinted.clone())
}

enum ProbeResult {
    Match,
    NeedMore,
    Mismatch,
}

fn probe_handshake_bytes(
    probe: &[u8],
    table: &Arc<Table>,
    method: AeadMethod,
    seed: &str,
) -> ProbeResult {
    let mut dec = PureDecoder::new(table.uplink.clone());
    let mut plain = vec![0u8; 256];
    let mut out_len = 0usize;
    let mut pos = 0usize;
    while pos < probe.len() && out_len < plain.len() {
        match dec.decode_into(&probe[pos..], &mut plain[out_len..]) {
            Ok((n, c)) => {
                out_len += n;
                pos += c;
                if c == 0 {
                    break;
                }
            }
            Err(_) => return ProbeResult::Mismatch,
        }
    }
    let decoded = &plain[..out_len];

    let msg_bytes = match method {
        AeadMethod::None => {
            if decoded.len() < KIP_HEADER_SIZE {
                return ProbeResult::NeedMore;
            }
            if &decoded[..3] != KIP_MAGIC {
                return ProbeResult::Mismatch;
            }
            let n = u16::from_be_bytes([decoded[4], decoded[5]]) as usize;
            if decoded.len() < KIP_HEADER_SIZE + n {
                return ProbeResult::NeedMore;
            }
            decoded[..KIP_HEADER_SIZE + n].to_vec()
        }
        AeadMethod::Aes128Gcm | AeadMethod::ChaCha20Poly1305 => {
            if decoded.len() < 2 {
                return ProbeResult::NeedMore;
            }
            let body_len = u16::from_be_bytes([decoded[0], decoded[1]]) as usize;
            if !(12 + 16..=65535).contains(&body_len) {
                return ProbeResult::Mismatch;
            }
            // 解码出足够字节后直接用 RecordStream 在内存中解包验证
            let mut full_decoded = Vec::with_capacity(2 + body_len);
            let mut d2 = PureDecoder::new(table.uplink.clone());
            let mut p2 = 0usize;
            let mut tmp = [0u8; 512];
            while p2 < probe.len() && full_decoded.len() < 2 + body_len {
                match d2.decode_into(&probe[p2..], &mut tmp) {
                    Ok((n, c)) => {
                        full_decoded.extend_from_slice(&tmp[..n]);
                        p2 += c;
                        if c == 0 {
                            break;
                        }
                    }
                    Err(_) => return ProbeResult::Mismatch,
                }
            }
            if full_decoded.len() < 2 + body_len {
                return ProbeResult::NeedMore;
            }
            let (psk_c2s, _psk_s2c) = derive_psk_directional_bases(seed);
            let Ok(msg) = sync_open_first_record(&full_decoded[..2 + body_len], method, &psk_c2s)
            else {
                return ProbeResult::Mismatch;
            };
            msg
        }
    };

    if msg_bytes.len() < KIP_HEADER_SIZE || &msg_bytes[..3] != KIP_MAGIC {
        return ProbeResult::Mismatch;
    }
    if msg_bytes[3] != KIP_TYPE_CLIENT_HELLO {
        return ProbeResult::Mismatch;
    }
    let plen = u16::from_be_bytes([msg_bytes[4], msg_bytes[5]]) as usize;
    if msg_bytes.len() < KIP_HEADER_SIZE + plen {
        return ProbeResult::NeedMore;
    }
    let Ok(ch) = ClientHello::decode(&msg_bytes[KIP_HEADER_SIZE..KIP_HEADER_SIZE + plen]) else {
        return ProbeResult::Mismatch;
    };
    if now_unix_secs().abs_diff(ch.timestamp) > KIP_HANDSHAKE_SKEW_SECS as u64 {
        return ProbeResult::Mismatch;
    }
    ProbeResult::Match
}

fn sync_open_first_record(
    frame: &[u8],
    method: AeadMethod,
    base_recv: &[u8; 32],
) -> io::Result<Vec<u8>> {
    use aws_lc_rs::{
        aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
        hmac,
    };
    if frame.len() < 2 + 12 + 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "short"));
    }
    let body = &frame[2..];
    let mut header = [0u8; 12];
    header.copy_from_slice(&body[..12]);
    let epoch = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let key = hmac::Key::new(hmac::HMAC_SHA256, base_recv);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"sudoku-record:");
    ctx.update(method.as_str().as_bytes());
    ctx.update(&epoch.to_be_bytes());
    let tag = ctx.sign();
    let unbound = match method {
        AeadMethod::Aes128Gcm => UnboundKey::new(&aead::AES_128_GCM, &tag.as_ref()[..16]),
        AeadMethod::ChaCha20Poly1305 => {
            UnboundKey::new(&aead::CHACHA20_POLY1305, &tag.as_ref()[..32])
        }
        AeadMethod::None => return Ok(frame.to_vec()),
    }
    .map_err(|_| io::Error::other("key"))?;
    let aead_key = LessSafeKey::new(unbound);
    let mut buf = body[12..].to_vec();
    let plain = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(header),
            Aad::from(header),
            &mut buf,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad tag"))?;
    Ok(plain.to_vec())
}

pub(crate) async fn select_table_by_probe<S: AsyncRead + Unpin>(
    stream: &mut S,
    pre_read: &mut Vec<u8>,
    tables: &[Arc<Table>],
    method: AeadMethod,
    seed: &str,
) -> io::Result<Arc<Table>> {
    if tables.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no table candidates",
        ));
    }
    if tables.len() == 1 {
        return Ok(tables[0].clone());
    }
    let mut candidates: Vec<Arc<Table>> = tables.to_vec();
    let mut chunk = [0u8; 4096];
    loop {
        if candidates.len() == 1 {
            return Ok(candidates.remove(0));
        }
        let mut need_more = false;
        let mut next = Vec::with_capacity(candidates.len());
        for table in candidates {
            match probe_handshake_bytes(pre_read, &table, method, seed) {
                ProbeResult::Match => return Ok(table),
                ProbeResult::NeedMore => {
                    need_more = true;
                    next.push(table);
                }
                ProbeResult::Mismatch => {}
            }
        }
        candidates = next;
        if candidates.is_empty() || !need_more {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake table selection failed",
            ));
        }
        if pre_read.len() >= MAX_PROBE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "handshake probe exceeded limit",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "handshake probe eof",
            ));
        }
        pre_read.extend_from_slice(&chunk[..n]);
    }
}

pub(crate) struct ServerHandshakeOutput<S> {
    pub(crate) stream: RecordStream<ObfsStream<S>>,
    pub(crate) user_hash: [u8; 8],
}

pub(crate) enum ServerHandshakeError<S> {
    Failed {
        err: io::Error,
        stream: S,
        recorded: Vec<u8>,
        overflow: bool,
    },
    Plain(io::Error),
}

#[derive(Clone, Debug)]
pub(crate) struct HandshakeParams {
    pub(crate) seed: String,
    pub(crate) method: AeadMethod,
    pub(crate) padding_min: u8,
    pub(crate) padding_max: u8,
    pub(crate) pure_downlink: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut raw: S,
    mut pre_read: Vec<u8>,
    http_prefix: Vec<u8>,
    tables: &[Arc<Table>],
    params: &HandshakeParams,
    replay: &ReplayCache,
) -> Result<ServerHandshakeOutput<S>, ServerHandshakeError<S>> {
    let selected =
        match select_table_by_probe(&mut raw, &mut pre_read, tables, params.method, &params.seed)
            .await
        {
            Ok(t) => t,
            Err(err) => {
                let mut recorded = http_prefix;
                let overflow = recorded.len() + pre_read.len() > MAX_PROBE_BYTES;
                if !overflow {
                    recorded.extend_from_slice(&pre_read);
                }
                return Err(ServerHandshakeError::Failed {
                    err,
                    stream: raw,
                    recorded,
                    overflow,
                });
            }
        };

    let mut obfs = ObfsStream::new_server(
        raw,
        &selected,
        params.padding_min,
        params.padding_max,
        params.pure_downlink,
        true,
    );
    obfs.set_pre_read(pre_read);

    let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&params.seed);
    let mut rc = RecordStream::new(obfs, params.method, psk_s2c, psk_c2s)
        .map_err(ServerHandshakeError::Plain)?;

    let fail_with_record = |rc: RecordStream<ObfsStream<S>>, err: io::Error| {
        let (rec, ov) = rc.inner().recorded_and_pending();
        let mut combined = http_prefix.clone();
        let overflow = ov || combined.len() + rec.len() > MAX_PROBE_BYTES;
        if !overflow {
            combined.extend_from_slice(&rec);
        }
        let stream = rc.into_inner().into_inner();
        ServerHandshakeError::Failed {
            err,
            stream,
            recorded: combined,
            overflow,
        }
    };

    let msg = match read_kip_message(&mut rc).await {
        Ok(m) => m,
        Err(e) => return Err(fail_with_record(rc, e)),
    };
    if msg.msg_type != KIP_TYPE_CLIENT_HELLO {
        return Err(fail_with_record(
            rc,
            io::Error::new(io::ErrorKind::InvalidData, "unexpected handshake message"),
        ));
    }
    let ch = match ClientHello::decode(&msg.payload) {
        Ok(c) => c,
        Err(e) => return Err(fail_with_record(rc, e)),
    };
    if now_unix_secs().abs_diff(ch.timestamp) > KIP_HANDSHAKE_SKEW_SECS as u64 {
        return Err(fail_with_record(
            rc,
            io::Error::new(io::ErrorKind::PermissionDenied, "handshake time skew"),
        ));
    }
    let resolved = match resolve_client_hello_table(&selected, tables, &ch) {
        Ok(t) => t,
        Err(e) => return Err(fail_with_record(rc, e)),
    };
    if !replay.allow(ch.user_hash, ch.nonce) {
        return Err(fail_with_record(
            rc,
            io::Error::new(io::ErrorKind::PermissionDenied, "handshake replay"),
        ));
    }
    if !resolved.same_pointer(&selected) {
        rc.inner_mut().replace_downlink(&resolved);
    }

    let (srv_priv, srv_pub) = generate_x25519().map_err(ServerHandshakeError::Plain)?;
    let shared = match x25519_agree(srv_priv, &ch.client_pub) {
        Ok(s) => s,
        Err(e) => return Err(fail_with_record(rc, e)),
    };
    let (sess_c2s, sess_s2c) = derive_session_directional_bases(&params.seed, &shared, &ch.nonce);

    let selected_feats = ch.features & KIP_FEAT_ALL;
    let sh = ServerHello {
        nonce: ch.nonce,
        server_pub: srv_pub,
        selected_feats,
    };
    if let Err(e) = write_kip_message(&mut rc, KIP_TYPE_SERVER_HELLO, &sh.encode()).await {
        return Err(fail_with_record(rc, e));
    }
    rc.rekey(sess_s2c, sess_c2s)
        .map_err(ServerHandshakeError::Plain)?;
    rc.inner_mut().stop_recording();

    Ok(ServerHandshakeOutput {
        stream: rc,
        user_hash: ch.user_hash,
    })
}

pub(crate) fn pick_client_table(tables: &[Arc<Table>]) -> io::Result<(Arc<Table>, Option<u32>)> {
    if tables.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no client tables configured",
        ));
    }
    if tables.len() == 1 {
        return Ok((tables[0].clone(), None));
    }
    let mut b = [0u8; 1];
    aws_rand::fill(&mut b).map_err(|_| io::Error::other("random table pick failed"))?;
    let idx = (b[0] as usize) % tables.len();
    let table = tables[idx].clone();
    let hint = table.hint();
    Ok((table, Some(hint)))
}

pub(crate) async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    raw: S,
    tables: &[Arc<Table>],
    params: &HandshakeParams,
    user_hash: [u8; 8],
) -> io::Result<RecordStream<ObfsStream<S>>> {
    let (table, table_hint) = pick_client_table(tables)?;
    let obfs = ObfsStream::new_client(
        raw,
        &table,
        params.padding_min,
        params.padding_max,
        params.pure_downlink,
    );
    let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&params.seed);
    let mut rc = RecordStream::new(obfs, params.method, psk_c2s, psk_s2c)?;

    let (cli_priv, cli_pub) = generate_x25519()?;
    let mut nonce = [0u8; 16];
    aws_rand::fill(&mut nonce).map_err(|_| io::Error::other("nonce gen failed"))?;
    let ch = ClientHello {
        timestamp: now_unix_secs(),
        user_hash,
        nonce,
        client_pub: cli_pub,
        features: KIP_FEAT_ALL,
        table_hint,
    };
    write_kip_message(&mut rc, KIP_TYPE_CLIENT_HELLO, &ch.encode()).await?;

    let msg = read_kip_message(&mut rc).await?;
    if msg.msg_type != KIP_TYPE_SERVER_HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected handshake response",
        ));
    }
    let sh = ServerHello::decode(&msg.payload)?;
    if sh.nonce != nonce {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "handshake nonce mismatch",
        ));
    }
    let shared = x25519_agree(cli_priv, &sh.server_pub)?;
    let (sess_c2s, sess_s2c) = derive_session_directional_bases(&params.seed, &shared, &nonce);
    rc.rekey(sess_c2s, sess_s2c)?;
    Ok(rc)
}

/// 内存态 Early Client Handshake 状态（供 HTTPMask `?ed=` / `X-Sudoku-Early` 使用）。
pub(crate) struct EarlyClientState {
    pub(crate) request_payload: Vec<u8>,
    params: HandshakeParams,
    table: Arc<Table>,
    nonce: [u8; 16],
    ephemeral: Option<EphemeralPrivateKey>,
    session_keys: Option<([u8; 32], [u8; 32])>,
}

impl EarlyClientState {
    pub(crate) async fn new(
        params: HandshakeParams,
        table: Arc<Table>,
        table_hint: Option<u32>,
        user_hash: [u8; 8],
    ) -> io::Result<Self> {
        let (cli_priv, cli_pub) = generate_x25519()?;
        let mut nonce = [0u8; 16];
        aws_rand::fill(&mut nonce).map_err(|_| io::Error::other("nonce gen failed"))?;
        let ch = ClientHello {
            timestamp: now_unix_secs(),
            user_hash,
            nonce,
            client_pub: cli_pub,
            features: KIP_FEAT_ALL,
            table_hint,
        };
        let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&params.seed);
        let mem: Vec<u8> = Vec::new();
        let obfs = ObfsStream::new_client(
            mem,
            &table,
            params.padding_min,
            params.padding_max,
            params.pure_downlink,
        );
        let mut rc = RecordStream::new(obfs, params.method, psk_c2s, psk_s2c)?;
        write_kip_message(&mut rc, KIP_TYPE_CLIENT_HELLO, &ch.encode()).await?;
        let request_payload = rc.into_inner().into_inner();
        Ok(Self {
            request_payload,
            params,
            table,
            nonce,
            ephemeral: Some(cli_priv),
            session_keys: None,
        })
    }

    pub(crate) async fn process_response(&mut self, payload: &[u8]) -> io::Result<()> {
        let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&self.params.seed);
        let obfs = ObfsStream::new_client(
            std::io::Cursor::new(payload),
            &self.table,
            self.params.padding_min,
            self.params.padding_max,
            self.params.pure_downlink,
        );
        let mut rc = RecordStream::new(obfs, self.params.method, psk_c2s, psk_s2c)?;
        let msg = read_kip_message(&mut rc).await?;
        if msg.msg_type != KIP_TYPE_SERVER_HELLO {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected early handshake message",
            ));
        }
        let sh = ServerHello::decode(&msg.payload)?;
        if sh.nonce != self.nonce {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "early handshake nonce mismatch",
            ));
        }
        let priv_key = self
            .ephemeral
            .take()
            .ok_or_else(|| io::Error::other("early ephemeral already consumed"))?;
        let shared = x25519_agree(priv_key, &sh.server_pub)?;
        let (sess_c2s, sess_s2c) =
            derive_session_directional_bases(&self.params.seed, &shared, &self.nonce);
        self.session_keys = Some((sess_c2s, sess_s2c));
        Ok(())
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.session_keys.is_some()
    }

    pub(crate) fn wrap_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        raw: S,
    ) -> io::Result<RecordStream<ObfsStream<S>>> {
        let (c2s, s2c) = self
            .session_keys
            .ok_or_else(|| io::Error::other("early handshake not completed"))?;
        let obfs = ObfsStream::new_client(
            raw,
            &self.table,
            self.params.padding_min,
            self.params.padding_max,
            self.params.pure_downlink,
        );
        RecordStream::new(obfs, self.params.method, c2s, s2c)
    }
}

/// 内存态 Early Server Handshake 状态（供 HTTPMask `TunnelServer` 使用）。
#[derive(Clone)]
pub(crate) struct EarlyServerState {
    pub(crate) response_payload: Vec<u8>,
    pub(crate) user_hash: [u8; 8],
    params: HandshakeParams,
    table: Arc<Table>,
    session_c2s: [u8; 32],
    session_s2c: [u8; 32],
}

impl EarlyServerState {
    pub(crate) fn wrap_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        raw: S,
    ) -> io::Result<RecordStream<ObfsStream<S>>> {
        let obfs = ObfsStream::new_server(
            raw,
            &self.table,
            self.params.padding_min,
            self.params.padding_max,
            self.params.pure_downlink,
            false,
        );
        RecordStream::new(obfs, self.params.method, self.session_s2c, self.session_c2s)
    }
}

pub(crate) async fn process_early_client_payload(
    params: &HandshakeParams,
    tables: &[Arc<Table>],
    payload: &[u8],
    replay: &ReplayCache,
) -> io::Result<EarlyServerState> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty early payload",
        ));
    }
    if tables.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no tables configured",
        ));
    }
    let mut first_err = None;
    for table in tables {
        match process_early_for_table(params, tables, table, payload, replay).await {
            Ok(state) => return Ok(state),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    Err(first_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "early handshake probe failed")
    }))
}

async fn process_early_for_table(
    params: &HandshakeParams,
    tables: &[Arc<Table>],
    table: &Arc<Table>,
    payload: &[u8],
    replay: &ReplayCache,
) -> io::Result<EarlyServerState> {
    let (psk_c2s, psk_s2c) = derive_psk_directional_bases(&params.seed);
    let obfs = ObfsStream::new_server(
        std::io::Cursor::new(payload),
        table,
        params.padding_min,
        params.padding_max,
        params.pure_downlink,
        false,
    );
    let mut rc = RecordStream::new(obfs, params.method, psk_s2c, psk_c2s)?;
    let msg = read_kip_message(&mut rc).await?;
    if msg.msg_type != KIP_TYPE_CLIENT_HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected early handshake message",
        ));
    }
    let ch = ClientHello::decode(&msg.payload)?;
    if now_unix_secs().abs_diff(ch.timestamp) > KIP_HANDSHAKE_SKEW_SECS as u64 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "time skew/replay",
        ));
    }
    let resolved = resolve_client_hello_table(table, tables, &ch)?;
    if !replay.allow(ch.user_hash, ch.nonce) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "replay detected",
        ));
    }
    let (srv_priv, srv_pub) = generate_x25519()?;
    let shared = x25519_agree(srv_priv, &ch.client_pub)?;
    let (sess_c2s, sess_s2c) = derive_session_directional_bases(&params.seed, &shared, &ch.nonce);
    let sh = ServerHello {
        nonce: ch.nonce,
        server_pub: srv_pub,
        selected_feats: ch.features & KIP_FEAT_ALL,
    };

    let resp_obfs = ObfsStream::new_server(
        Vec::<u8>::new(),
        &resolved,
        params.padding_min,
        params.padding_max,
        params.pure_downlink,
        false,
    );
    let mut resp_rc = RecordStream::new(resp_obfs, params.method, psk_s2c, psk_c2s)?;
    write_kip_message(&mut resp_rc, KIP_TYPE_SERVER_HELLO, &sh.encode()).await?;
    let response_payload = resp_rc.into_inner().into_inner();

    Ok(EarlyServerState {
        response_payload,
        user_hash: ch.user_hash,
        params: params.clone(),
        table: resolved,
        session_c2s: sess_c2s,
        session_s2c: sess_s2c,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::sudoku::table::build_server_tables;

    #[test]
    fn replay_cache_bounds_outer_users_and_evicts_oldest() {
        let cache = ReplayCache::new();
        let nonce = [0xaa; 16];
        for i in 0..REPLAY_MAX_USERS {
            let user = (i as u64).to_be_bytes();
            assert!(cache.allow(user, nonce));
        }
        // 触发淘汰最久未活跃的用户 0
        let overflow_user = (REPLAY_MAX_USERS as u64).to_be_bytes();
        assert!(cache.allow(overflow_user, nonce));

        let len = cache.inner.lock().unwrap().users.len();
        assert!(len <= REPLAY_MAX_USERS);
        // 用户 0 已被淘汰，其 nonce 不再被拦截；最新用户仍被防重放拦截
        assert!(!cache.allow(overflow_user, nonce));
        assert!(cache.allow(0u64.to_be_bytes(), nonce));
    }

    #[tokio::test]
    async fn early_multi_table_does_not_poison_replay_on_hint_mismatch() {
        let seed = "multi-table-replay-seed";
        let tables = build_server_tables(
            seed,
            "prefer_entropy",
            None,
            &["xpxvvpvv".to_owned(), "pxvxvpvv".to_owned()],
        )
        .unwrap();
        assert!(tables.len() >= 2);
        let params = HandshakeParams {
            seed: seed.to_owned(),
            method: AeadMethod::ChaCha20Poly1305,
            padding_min: 0,
            padding_max: 0,
            pure_downlink: true,
        };
        let replay = ReplayCache::new();
        let user_hash = [1, 2, 3, 4, 5, 6, 7, 8];
        // 选择末尾自定义表（非首位），即使 table 0 探测失败也不得提前污染 replay cache
        let target_table = tables.last().unwrap().clone();
        let early = EarlyClientState::new(
            params.clone(),
            target_table.clone(),
            Some(target_table.hint()),
            user_hash,
        )
        .await
        .unwrap();

        let err = process_early_for_table(
            &params,
            &tables,
            &tables[0],
            &early.request_payload,
            &replay,
        )
        .await;
        assert!(err.is_err());

        // 同一 payload 通过完整多表入口仍应成功（未被 table 0 误记为 replay）
        let state = process_early_client_payload(&params, &tables, &early.request_payload, &replay)
            .await
            .unwrap();
        assert_eq!(state.user_hash, user_hash);
        // 第二次重放则应被拒绝
        assert!(
            process_early_client_payload(&params, &tables, &early.request_payload, &replay)
                .await
                .is_err()
        );
    }
}
