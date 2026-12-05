use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::Mutex;
use std::time::Duration;

use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{MlKem768, Seed};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::vless_encryption::{AuthenticationKey, Decryption, XorMode};

use super::crypto::{
    Aead, Cipher, Ctr, counter_nonce, decode_header, decode_length, derive_aead, encode_length,
    invalid, open_message, random_below, random_between, random_fill, seal_message,
};
use super::record::Encrypted;
use super::xor::{Inner, XorStream};
use super::{
    ENCRYPTED_LENGTH_LEN, ENCRYPTED_TICKET_LEN, IV_LEN, LENGTH_LEN, MAX_NONCE, MAX_SESSIONS,
    MIN_PADDING, MLKEM_CIPHERTEXT_LEN, MLKEM_PUBLIC_LEN, PFS_BLOCK_LEN, PFS_PUBLIC_LEN,
    RECORD_HEADER, SERVER_HELLO_PREFIX, TAG_LEN, TICKET_LEN, X25519_LEN,
};

// --------------------------------------------------------------------------
// 服务端预置状态
// --------------------------------------------------------------------------

/// 认证密钥的私有部分。
enum Secret {
    X25519(PrivateKey),
    MlKem(Box<ml_kem::DecapsulationKey<MlKem768>>),
}

struct AcceptHandshake {
    united: [u8; 96],
    out_iv: [u8; IV_LEN],
    in_iv: [u8; IV_LEN],
    out_aead: Aead,
    in_aead: Aead,
}

struct KeyEntry {
    secret: Secret,
    /// 线路上的公钥字节（X25519 32 字节 / ML-KEM 1184 字节）。
    public: Vec<u8>,
    /// 该密钥在中继区占用的字节数。
    index: usize,
    /// 下一密钥公钥的 BLAKE3 摘要。
    hash: [u8; 32],
}

impl KeyEntry {
    fn new(key: &AuthenticationKey) -> io::Result<Self> {
        match key {
            AuthenticationKey::X25519(seed) => {
                let private = PrivateKey::from_private_key(&X25519, seed)
                    .map_err(|_| invalid("VLESS Encryption X25519 私钥无效"))?;
                let public = private
                    .compute_public_key()
                    .map_err(|_| invalid("VLESS Encryption X25519 公钥推导失败"))?;
                let public = public.as_ref().to_vec();
                Ok(Self {
                    secret: Secret::X25519(private),
                    index: X25519_LEN,
                    hash: *blake3::hash(&public).as_bytes(),
                    public,
                })
            }
            AuthenticationKey::MlKem768(seed) => {
                let key = ml_kem::DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
                let public = key.encapsulation_key().to_bytes().as_slice().to_vec();
                if public.len() != MLKEM_PUBLIC_LEN {
                    return Err(invalid("VLESS Encryption ML-KEM 公钥长度异常"));
                }
                Ok(Self {
                    secret: Secret::MlKem(Box::new(key)),
                    index: MLKEM_CIPHERTEXT_LEN,
                    hash: *blake3::hash(&public).as_bytes(),
                    public,
                })
            }
        }
    }

    /// 用本端认证私钥从中继区恢复共享密钥。
    fn agree(&self, relay: &[u8]) -> io::Result<[u8; 32]> {
        match &self.secret {
            Secret::X25519(private) => {
                // 上游的可塑性防护：拒绝最后一字节最高位为 1 的公钥。
                if relay[X25519_LEN - 1] > 127 {
                    return Err(invalid("VLESS Encryption X25519 公钥最高位非法"));
                }
                agreement::agree(
                    private,
                    UnparsedPublicKey::new(&X25519, relay),
                    invalid("VLESS Encryption X25519 协商失败"),
                    |secret| {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(secret);
                        Ok(key)
                    },
                )
            }
            Secret::MlKem(key) => {
                let mut ciphertext = [0u8; MLKEM_CIPHERTEXT_LEN];
                ciphertext.copy_from_slice(relay);
                let shared = key.decapsulate(&ml_kem::Ciphertext::<MlKem768>::from(ciphertext));
                let mut out = [0u8; 32];
                out.copy_from_slice(shared.as_slice());
                Ok(out)
            }
        }
    }
}

/// padding 生成器；未配置时使用上游默认值。
pub(super) struct Padding {
    lens: Vec<[u32; 3]>,
    gaps: Vec<[u32; 3]>,
}

impl Padding {
    const DEFAULT_LENS: [[u32; 3]; 2] = [[100, 111, 1111], [50, 0, 3333]];
    const DEFAULT_GAPS: [[u32; 3]; 1] = [[75, 0, 111]];

    pub(super) fn new(lens: &[[u32; 3]], gaps: &[[u32; 3]]) -> Self {
        if lens.is_empty() {
            Self {
                lens: Self::DEFAULT_LENS.to_vec(),
                gaps: Self::DEFAULT_GAPS.to_vec(),
            }
        } else {
            Self {
                lens: lens.to_vec(),
                gaps: gaps.to_vec(),
            }
        }
    }

    /// 返回 padding 总长度、每段写入长度（首段尚未叠加固定前缀）与段间间隔。
    pub(super) fn choose(&self) -> io::Result<(usize, Vec<usize>, Vec<Duration>)> {
        let mut total = 0usize;
        let mut lengths = Vec::with_capacity(self.lens.len());
        for group in &self.lens {
            let length = if group[0] >= random_below(100)? {
                random_between(group[1], group[2])? as usize
            } else {
                0
            };
            total += length;
            lengths.push(length);
        }
        let mut gaps = Vec::with_capacity(self.gaps.len());
        for group in &self.gaps {
            let gap = if group[0] >= random_below(100)? {
                random_between(group[1], group[2])?
            } else {
                0
            };
            gaps.push(Duration::from_millis(u64::from(gap)));
        }
        Ok((total, lengths, gaps))
    }
}

struct Session {
    pfs_key: [u8; 64],
    /// 已用过的 nfsKey，用于阻止 0-RTT 重放。
    used: HashSet<[u8; 32]>,
    expires_at: std::time::Instant,
}

enum TicketLookup {
    Valid([u8; 64]),
    Expired,
    Replayed,
}

/// 0-RTT 票据与会话；使用单调时钟防止墙钟回拨，并以全局重放条目上限防止内存乘法放大。
struct Sessions {
    sessions: HashMap<[u8; TICKET_LEN], Session>,
    tickets: VecDeque<[u8; TICKET_LEN]>,
    total_used: usize,
}

impl Sessions {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            tickets: VecDeque::new(),
            total_used: 0,
        }
    }

    fn remove_ticket(&mut self, ticket: &[u8; TICKET_LEN]) {
        if let Some(removed) = self.sessions.remove(ticket) {
            self.total_used = self.total_used.saturating_sub(removed.used.len());
        }
    }

    fn purge(&mut self, now: std::time::Instant) {
        while let Some(front) = self.tickets.front().copied() {
            let expired = self
                .sessions
                .get(&front)
                .is_none_or(|session| session.expires_at <= now);
            if expired {
                self.tickets.pop_front();
                self.remove_ticket(&front);
            } else {
                break;
            }
        }
    }

    fn remember(
        &mut self,
        ticket: [u8; TICKET_LEN],
        pfs_key: [u8; 64],
        expires_at: std::time::Instant,
    ) {
        self.remove_ticket(&ticket);
        self.sessions.insert(
            ticket,
            Session {
                pfs_key,
                used: HashSet::new(),
                expires_at,
            },
        );
        self.tickets.push_back(ticket);
        while self.tickets.len() > MAX_SESSIONS {
            if let Some(oldest) = self.tickets.pop_front() {
                self.remove_ticket(&oldest);
            }
        }
    }

    fn lookup(
        &mut self,
        ticket: &[u8; TICKET_LEN],
        nfs_key: &[u8; 32],
        now: std::time::Instant,
        replay_limit: usize,
    ) -> TicketLookup {
        let Some(session) = self.sessions.get_mut(ticket) else {
            return TicketLookup::Expired;
        };
        if session.expires_at <= now {
            self.remove_ticket(ticket);
            return TicketLookup::Expired;
        }
        if session.used.contains(nfs_key) || self.total_used >= replay_limit {
            // 无法再安全记录重放时失败关闭。
            return TicketLookup::Replayed;
        }
        session.used.insert(*nfs_key);
        self.total_used += 1;
        TicketLookup::Valid(session.pfs_key)
    }
}

/// 一个入站的 VLESS Encryption 服务端状态。
pub(crate) struct Prepared {
    keys: Vec<KeyEntry>,
    relays_len: usize,
    xor_mode: XorMode,
    seconds_from: u64,
    seconds_to: u64,
    padding: Padding,
    sessions: Mutex<Sessions>,
    replay_limit: usize,
}

impl Prepared {
    pub(crate) fn new(config: &Decryption, replay_limit: usize) -> io::Result<Self> {
        let mut keys = Vec::with_capacity(config.keys.len());
        for key in &config.keys {
            keys.push(KeyEntry::new(key)?);
        }
        if keys.is_empty() {
            return Err(invalid("VLESS Encryption 至少需要一个认证密钥"));
        }
        // 每个密钥贡献 index + 32 字节，最后一个不再跟随哈希块。
        let relays_len = keys.iter().map(|key| key.index + 32).sum::<usize>() - 32;
        Ok(Self {
            keys,
            relays_len,
            xor_mode: config.xor_mode,
            seconds_from: config.seconds_from,
            seconds_to: config.seconds_to,
            padding: Padding::new(&config.padding_lens, &config.padding_gaps),
            sessions: Mutex::new(Sessions::new()),
            replay_limit: replay_limit.max(1),
        })
    }

    /// 完成 1-RTT/0-RTT 握手并返回记录层。
    ///
    /// 握手逻辑统一在 `&mut dyn crate::tls::Io` 上执行，避免 17+ 传输层类型重复单态化握手状态机。
    pub(crate) async fn accept<S>(&self, mut stream: S) -> io::Result<Encrypted<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let handshake = self.accept_handshake(&mut stream).await?;
        let inner = self.wrap_inner(
            stream,
            &handshake.united,
            &handshake.out_iv,
            &handshake.in_iv,
            0,
            0,
        );
        Ok(Encrypted::new(
            inner,
            handshake.out_aead,
            handshake.in_aead,
            None,
        ))
    }

    async fn accept_handshake(
        &self,
        stream: &mut dyn crate::tls::Io,
    ) -> io::Result<AcceptHandshake> {
        let mut iv_relays = vec![0u8; IV_LEN + self.relays_len];
        stream.read_exact(&mut iv_relays).await?;
        let mut iv = [0u8; IV_LEN];
        iv.copy_from_slice(&iv_relays[..IV_LEN]);
        let relays = &mut iv_relays[IV_LEN..];

        let mut offset = 0usize;
        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Ctr> = None;
        for (position, key) in self.keys.iter().enumerate() {
            if let Some(ctr) = last_ctr.as_mut() {
                // 恢复被上一密钥 CTR 混淆的下一中继区。
                ctr.apply(&mut relays[offset..offset + X25519_LEN]);
            }
            let relay = &mut relays[offset..offset + key.index];
            if self.xor_mode != XorMode::Native {
                Ctr::new(&key.public, &iv).apply(relay);
            }
            nfs_key = key.agree(relay)?;
            if position + 1 == self.keys.len() {
                break;
            }
            offset += key.index;
            let mut ctr = Ctr::new(&nfs_key, &iv);
            ctr.apply(&mut relays[offset..offset + 32]);
            if relays[offset..offset + 32] != self.keys[position + 1].hash {
                return Err(invalid("VLESS Encryption 中继哈希不匹配"));
            }
            offset += 32;
            last_ctr = Some(ctr);
        }

        let mut length_block = [0u8; ENCRYPTED_LENGTH_LEN];
        stream.read_exact(&mut length_block).await?;
        // 客户端用 AES-256-GCM 或 ChaCha20-Poly1305；解码失败即切换（与上游一致）。
        let mut use_aes = true;
        let mut nfs = derive_aead(&iv, &nfs_key, use_aes)?;
        let length_plain = match open_message(&nfs, &counter_nonce(1), &[], &length_block) {
            Ok(plain) => plain,
            Err(_) => {
                use_aes = false;
                nfs = derive_aead(&iv, &nfs_key, use_aes)?;
                open_message(&nfs, &counter_nonce(1), &[], &length_block)?
            }
        };
        if length_plain.len() != LENGTH_LEN {
            return Err(invalid("VLESS Encryption 长度块异常"));
        }
        let length = decode_length(&length_plain);
        tracing::debug!(
            event = "vless_encryption_handshake",
            length,
            "VLESS Encryption 握手长度"
        );

        if length == ENCRYPTED_TICKET_LEN {
            return self
                .accept_zero_rtt_handshake(stream, iv, &nfs, use_aes, nfs_key)
                .await;
        }
        if length < PFS_BLOCK_LEN {
            return Err(invalid("VLESS Encryption PFS 交换块过短"));
        }

        let mut pfs_block = vec![0u8; length];
        stream.read_exact(&mut pfs_block).await?;
        let pfs_plain = open_message(&nfs, &counter_nonce(2), &[], &pfs_block)?;
        if pfs_plain.len() < PFS_PUBLIC_LEN {
            return Err(invalid("VLESS Encryption PFS 公钥长度不足"));
        }

        let mut mlkem_public = [0u8; MLKEM_PUBLIC_LEN];
        mlkem_public.copy_from_slice(&pfs_plain[..MLKEM_PUBLIC_LEN]);
        let mut peer_x25519 = [0u8; X25519_LEN];
        peer_x25519.copy_from_slice(&pfs_plain[MLKEM_PUBLIC_LEN..PFS_PUBLIC_LEN]);

        let encapsulation = ml_kem::EncapsulationKey::<MlKem768>::new(&mlkem_public.into())
            .map_err(|_| invalid("VLESS Encryption PFS ML-KEM 公钥无效"))?;
        let (encapsulated, mlkem_shared) = encapsulation.encapsulate();
        let ephemeral = PrivateKey::generate(&X25519)
            .map_err(|_| invalid("VLESS Encryption 临时密钥生成失败"))?;
        let ephemeral_public = ephemeral
            .compute_public_key()
            .map_err(|_| invalid("VLESS Encryption 临时公钥推导失败"))?;
        let x25519_shared = agreement::agree(
            &ephemeral,
            UnparsedPublicKey::new(&X25519, peer_x25519),
            invalid("VLESS Encryption PFS X25519 协商失败"),
            |secret| {
                let mut key = [0u8; 32];
                key.copy_from_slice(secret);
                Ok(key)
            },
        )?;

        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_shared.as_slice());
        pfs_key[32..].copy_from_slice(&x25519_shared);
        let mut united = [0u8; 96];
        united[..64].copy_from_slice(&pfs_key);
        united[64..].copy_from_slice(&nfs_key);
        let mut pfs_public = Vec::with_capacity(PFS_PUBLIC_LEN);
        pfs_public.extend_from_slice(encapsulated.as_slice());
        pfs_public.extend_from_slice(ephemeral_public.as_ref());

        // 下行上下文是服务端 PFS 公钥明文，上行上下文是客户端 PFS 公钥明文。
        let out_cipher = derive_aead(&pfs_public, &united, use_aes)?;
        let in_cipher = derive_aead(&pfs_plain[..PFS_PUBLIC_LEN], &united, use_aes)?;

        let mut ticket = [0u8; TICKET_LEN];
        random_fill(&mut ticket)?;
        let seconds = self.ticket_seconds()?;
        ticket[..LENGTH_LEN].copy_from_slice(&(seconds as u16).to_be_bytes());
        if seconds > 0 {
            self.remember(&ticket, &pfs_key);
        }

        let (padding_len, mut lengths, gaps) = self.padding.choose()?;
        // 首组 padding 由配置保证至少 35 字节；这里再防御一次，避免长度字段下溢。
        if padding_len < MIN_PADDING || lengths.is_empty() {
            return Err(invalid("VLESS Encryption padding 长度不足"));
        }
        let total = SERVER_HELLO_PREFIX + padding_len;
        let mut hello = Vec::with_capacity(total);
        hello.extend_from_slice(&seal_message(&nfs, &MAX_NONCE, &[], &pfs_public)?);
        hello.extend_from_slice(&seal_message(&out_cipher, &counter_nonce(1), &[], &ticket)?);
        let padding_body = vec![0u8; padding_len - ENCRYPTED_LENGTH_LEN - TAG_LEN];
        hello.extend_from_slice(&seal_message(
            &out_cipher,
            &counter_nonce(2),
            &[],
            &encode_length(padding_len - ENCRYPTED_LENGTH_LEN),
        )?);
        hello.extend_from_slice(&seal_message(
            &out_cipher,
            &counter_nonce(3),
            &[],
            &padding_body,
        )?);
        debug_assert_eq!(hello.len(), total);

        // 首段长度叠加固定前缀后按 padding 分组分片写出。
        if let Some(first) = lengths.first_mut() {
            *first += SERVER_HELLO_PREFIX;
        }
        let mut written = 0usize;
        for (index, length) in lengths.iter().enumerate() {
            if *length > 0 {
                stream.write_all(&hello[written..written + length]).await?;
                written += length;
            }
            if let Some(gap) = gaps.get(index)
                && !gap.is_zero()
            {
                tokio::time::sleep(*gap).await;
            }
        }
        if written != hello.len() {
            return Err(invalid("VLESS Encryption padding 长度不一致"));
        }
        // 消息承载（WS/gRPC/XHTTP）需要显式 flush，否则会等待客户端读取前死锁。
        stream.flush().await?;

        // 客户端 padding：长度块与实体各占一个 nonce。
        let mut block = [0u8; ENCRYPTED_LENGTH_LEN];
        stream.read_exact(&mut block).await?;
        let plain = open_message(&nfs, &counter_nonce(3), &[], &block)?;
        let client_padding = decode_length(&plain);
        let mut padding = vec![0u8; client_padding];
        stream.read_exact(&mut padding).await?;
        open_message(&nfs, &counter_nonce(4), &[], &padding)?;

        Ok(AcceptHandshake {
            united,
            out_iv: ticket,
            in_iv: iv,
            out_aead: Aead::from_cipher(out_cipher, united, use_aes, counter_nonce(3)),
            in_aead: Aead::from_cipher(in_cipher, united, use_aes, [0u8; 12]),
        })
    }

    async fn accept_zero_rtt_handshake(
        &self,
        stream: &mut dyn crate::tls::Io,
        iv: [u8; IV_LEN],
        nfs: &Cipher,
        use_aes: bool,
        nfs_key: [u8; 32],
    ) -> io::Result<AcceptHandshake> {
        if self.seconds_from == 0 && self.seconds_to == 0 {
            return Err(invalid("VLESS Encryption 未启用 0-RTT"));
        }
        let mut encrypted_ticket = [0u8; ENCRYPTED_TICKET_LEN];
        stream.read_exact(&mut encrypted_ticket).await?;
        let plain = open_message(nfs, &counter_nonce(2), &[], &encrypted_ticket)?;
        if plain.len() != TICKET_LEN {
            return Err(invalid("VLESS Encryption 票据长度异常"));
        }
        let mut ticket = [0u8; TICKET_LEN];
        ticket.copy_from_slice(&plain);

        // 锁不得跨 await：先取出查找结果，再处理需要写回噪声的分支。
        let lookup = {
            let mut sessions = self
                .sessions
                .lock()
                .map_err(|_| io::Error::other("VLESS Encryption 会话锁失效"))?;
            let now = std::time::Instant::now();
            sessions.purge(now);
            sessions.lookup(&ticket, &nfs_key, now, self.replay_limit)
        };
        let pfs_key = match lookup {
            TicketLookup::Valid(key) => {
                tracing::debug!(
                    event = "vless_encryption_0rtt",
                    "VLESS Encryption 0-RTT 票据已接受"
                );
                key
            }
            TicketLookup::Replayed => {
                return Err(invalid("VLESS Encryption 检测到 0-RTT 重放"));
            }
            TicketLookup::Expired => {
                // 与上游一致：回一段随机噪声让客户端发起完整握手。
                let length = random_between(1279, 2279)? as usize;
                let mut noise = vec![0u8; length];
                loop {
                    random_fill(&mut noise)?;
                    if decode_header(&noise[..RECORD_HEADER]).is_err() {
                        break;
                    }
                }
                stream.write_all(&noise).await?;
                return Err(invalid("VLESS Encryption 票据已过期"));
            }
        };

        let mut united = [0u8; 96];
        united[..64].copy_from_slice(&pfs_key);
        united[64..].copy_from_slice(&nfs_key);

        let mut pre_write = [0u8; 16];
        random_fill(&mut pre_write)?;
        let out_cipher = derive_aead(&pre_write, &united, use_aes)?;
        // 上行上下文固定为客户端票据密文本身。
        let in_cipher = derive_aead(&encrypted_ticket, &united, use_aes)?;

        // 0-RTT 前缀必须在握手阶段立即写出：客户端会先读走这 16 字节再构造
        // XOR 层，若推迟到首条记录会互相等待。
        stream.write_all(&pre_write).await?;
        stream.flush().await?;
        Ok(AcceptHandshake {
            united,
            out_iv: pre_write,
            in_iv: iv,
            out_aead: Aead::from_cipher(out_cipher, united, use_aes, [0u8; 12]),
            in_aead: Aead::from_cipher(in_cipher, united, use_aes, [0u8; 12]),
        })
    }

    /// `random` 模式在记录层之下包裹 XOR 流；输出 IV 与跳过长度因握手方式而异。
    fn wrap_inner<S>(
        &self,
        stream: S,
        united: &[u8; 96],
        out_iv: &[u8; IV_LEN],
        in_iv: &[u8; IV_LEN],
        out_skip: usize,
        in_skip: usize,
    ) -> Inner<S> {
        if self.xor_mode == XorMode::Random {
            Inner::Xor(XorStream::new(
                stream,
                Ctr::new(united, out_iv),
                Ctr::new(united, in_iv),
                out_skip,
                in_skip,
            ))
        } else {
            Inner::Plain(stream)
        }
    }

    fn ticket_seconds(&self) -> io::Result<u64> {
        if self.seconds_to == 0 {
            // 上游：from * RandBetween(50, 100) / 100，即 50%~99%。
            let percent = random_between(50, 100)?;
            Ok(self.seconds_from * u64::from(percent) / 100)
        } else {
            Ok(u64::from(random_between(
                self.seconds_from as u32,
                self.seconds_to as u32,
            )?))
        }
    }

    fn remember(&self, ticket: &[u8; TICKET_LEN], pfs_key: &[u8; 64]) {
        let Ok(mut sessions) = self.sessions.lock() else {
            return;
        };
        let now = std::time::Instant::now();
        sessions.purge(now);
        let keep = self.seconds_from.max(self.seconds_to).saturating_add(120);
        let expires_at = now
            .checked_add(Duration::from_secs(keep))
            .unwrap_or(now + Duration::from_secs(3600));
        sessions.remember(*ticket, *pfs_key, expires_at);
    }
}
