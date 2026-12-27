use super::*;

/// 每监听入口共享的会话表；POST与GET可来自不同物理连接。
pub(crate) struct Pool {
    pub(super) sessions: Mutex<HashMap<String, Arc<Session>>>,
    pub(super) slots: Arc<Semaphore>,
    pub(super) stats: Arc<crate::telemetry::Stats>,
    pub(super) max_buffered: usize,
    pub(super) ttl: Duration,
    /// 全入口共享的排队字节预算。每段排队负载持有等量 permit，
    /// 被下行读走即归还。此前只有「条数」上限，未认证流量可以按
    /// 会话数 × 条数 × 单条上限累积到 GiB 级。
    pub(super) buffer_bytes: Arc<Semaphore>,
    pub(super) shutdown: CancellationToken,
    pub(super) children: Option<crate::forward::TaskTracker>,
}

impl Pool {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new(
        xhttp: &Xhttp,
        limits: &Limits,
        // 进程级共享的排队字节预算；由 `Context` 持有并注入所有入口。
        buffer_bytes: Arc<Semaphore>,
        stats: Arc<crate::telemetry::Stats>,
    ) -> Arc<Self> {
        Self::new_with_lifecycle(
            xhttp,
            limits,
            buffer_bytes,
            stats,
            CancellationToken::new(),
            None,
        )
    }

    pub(crate) fn new_with_lifecycle(
        xhttp: &Xhttp,
        limits: &Limits,
        buffer_bytes: Arc<Semaphore>,
        stats: Arc<crate::telemetry::Stats>,
        shutdown: CancellationToken,
        children: Option<crate::forward::TaskTracker>,
    ) -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
            slots: Arc::new(Semaphore::new(limits.max_xhttp_sessions)),
            stats,
            max_buffered: xhttp.sc_max_buffered_posts,
            ttl: Duration::from_millis(xhttp.session_ttl_ms),
            buffer_bytes,
            shutdown,
            children,
        })
    }

    pub(super) fn open(self: &Arc<Self>, id: String) -> io::Result<Arc<Session>> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(existing) = sessions.get(&id) {
            return Ok(existing.clone());
        }
        let slot = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "XHTTP会话上限"))?;
        let gauge = self.stats.enter(Gauge::Xhttp);
        let (tx, rx) = mpsc::channel(self.max_buffered.max(1));
        let lane = Arc::new(Session {
            id: id.clone(),
            state: Mutex::new(State::default()),
            push: tokio::sync::Mutex::new(()),
            tx: Mutex::new(Some(tx)),
            rx: Mutex::new(Some(rx)),
            authenticated: CancellationToken::new(),
            reader_closed: CancellationToken::new(),
            failed: CancellationToken::new(),
            lease: Lease::new(SessionHold {
                _slot: slot,
                _gauge: gauge,
            }),
            budget: self.buffer_bytes.clone(),
        });
        sessions.insert(id, lane.clone());
        drop(sessions);
        self.spawn_reaper(&lane);
        Ok(lane)
    }

    #[cfg(test)]
    pub(super) fn get(&self, id: &str) -> Option<Arc<Session>> {
        crate::sync::locked(&self.sessions).get(id).cloned()
    }

    pub(super) fn remove(&self, lane: &Session) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if sessions
            .get(&lane.id)
            .is_some_and(|current| std::ptr::eq(current.as_ref(), lane))
        {
            sessions.remove(&lane.id);
        }
    }

    pub(super) fn spawn_reaper(self: &Arc<Self>, session: &Arc<Session>) {
        let pool = Arc::downgrade(self);
        let ttl = self.ttl;
        let closed = session.reader_closed.clone();
        let shutdown = self.shutdown.clone();
        let session = Arc::downgrade(session);
        let task = async move {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                _ = closed.cancelled() => {}
                _ = tokio::time::sleep(ttl) => {}
            }
            let Some(session) = session.upgrade() else {
                return;
            };
            let mut state = crate::sync::locked(&session.state);
            if state.connected && !shutdown.is_cancelled() {
                return;
            }
            session.close(&mut state);
            drop(state);
            if let Some(pool) = pool.upgrade() {
                pool.remove(&session);
            }
        };
        if let Some(children) = &self.children {
            children.spawn(task);
        } else {
            tokio::spawn(task);
        }
    }
}

pub(super) struct SessionGuard<'a> {
    pub(super) pool: &'a Pool,
    pub(super) lane: &'a Session,
}

impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        self.lane.close(&mut crate::sync::locked(&self.lane.state));
        self.pool.remove(self.lane);
    }
}

pub(super) struct SessionHold {
    pub(super) _slot: OwnedSemaphorePermit,
    pub(super) _gauge: GaugeGuard,
}

#[derive(Default)]
pub(super) struct State {
    pub(super) next_seq: u64,
    pub(super) pending: BTreeMap<u64, QueuedChunk>,
    pub(super) pending_bytes: usize,
    pub(super) connected: bool,
    pub(super) upload_attached: bool,
    pub(super) upload_auth: Vec<WeakAuthSlot>,
}

pub(crate) struct Session {
    pub(super) id: String,
    pub(super) state: Mutex<State>,
    pub(super) push: tokio::sync::Mutex<()>,
    pub(super) tx: Mutex<Option<mpsc::Sender<QueuedChunk>>>,
    pub(super) rx: Mutex<Option<mpsc::Receiver<QueuedChunk>>>,
    pub(super) authenticated: CancellationToken,
    pub(super) reader_closed: CancellationToken,
    pub(super) failed: CancellationToken,
    pub(super) lease: Lease,
    /// 本入口的共享排队字节预算（来自 `Pool`）。
    pub(super) budget: Arc<Semaphore>,
}

impl Session {
    pub(super) fn lease(&self) -> Lease {
        self.lease.clone()
    }

    /// 入队一段**已经在共享字节预算内**的负载。
    ///
    /// permit 随数据一起转移给 reader，读完即释放。调用方负责在
    /// 复制数据**之前**申请额度，避免先分配再拒绝。
    pub(super) async fn push_queued(&self, chunk: QueuedChunk) -> io::Result<()> {
        let Some(sender) = crate::sync::locked(&self.tx).clone() else {
            return Err(closed());
        };
        tokio::select! {
            biased;
            _ = self.reader_closed.cancelled() => Err(closed()),
            result = sender.send(chunk) => result.map_err(|_| closed()),
        }
    }

    /// 申请预算后入队（先申请、再复制，避免先分配再拒绝）。
    pub(super) async fn push_with_budget(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let permit = reserve(&self.budget, bytes.len())?;
        self.push_queued((bytes.to_vec(), permit)).await
    }

    /// packet-up 有序交付：允许乱序到达，缓冲有界，重复/超界失败关闭。
    pub(super) async fn push_seq(
        &self,
        seq: u64,
        chunk: QueuedChunk,
        max_post: usize,
        auth: Option<&AuthSlot>,
    ) -> io::Result<()> {
        let _serial = self.push.lock().await;
        {
            let mut state = crate::sync::locked(&self.state);
            if self.reader_closed.is_cancelled() {
                return Err(closed());
            }
            if state.upload_attached {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "XHTTP上行模式冲突",
                ));
            }
            if seq < state.next_seq || seq == u64::MAX {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "无效XHTTP序号",
                ));
            }
            if seq != state.next_seq {
                if state.pending.len() >= 1024 || state.pending.contains_key(&seq) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "XHTTP序号缓冲超限",
                    ));
                }
                let buffered = state.pending_bytes + chunk.0.len();
                if buffered > max_post.saturating_mul(2).max(CHUNK_LIMIT) {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "XHTTP序号缓冲超限",
                    ));
                }
                state.pending_bytes = buffered;
                state.pending.insert(seq, chunk);
                if let Some(auth) = auth {
                    self.bind_upload_auth(&mut state, auth);
                }
                return Ok(());
            }
        }
        let Some(sender) = crate::sync::locked(&self.tx).clone() else {
            return Err(closed());
        };
        // 取消发生在已入队一部分之后时，不能留下无人推进的连续包。
        struct PartialPush<'a>(&'a Session, bool);
        impl Drop for PartialPush<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.fail();
                }
            }
        }
        let mut partial = PartialPush(self, false);
        let mut first = Some(chunk);
        loop {
            if first.is_none() {
                let state = crate::sync::locked(&self.state);
                if !state.pending.contains_key(&state.next_seq) {
                    partial.1 = false;
                    return Ok(());
                }
            }
            let permit = tokio::select! {
                biased;
                _ = self.reader_closed.cancelled() => return Err(closed()),
                permit = sender.reserve() => permit.map_err(|_| closed())?,
            };
            let mut state = crate::sync::locked(&self.state);
            if self.reader_closed.is_cancelled() || state.upload_attached {
                return Err(closed());
            }
            let chunk = if let Some(chunk) = first.take() {
                if let Some(auth) = auth {
                    self.bind_upload_auth(&mut state, auth);
                }
                chunk
            } else {
                let next = state.next_seq;
                let chunk = state.pending.remove(&next).expect("序号由 push 锁串行化");
                state.pending_bytes -= chunk.0.len();
                chunk
            };
            state.next_seq += 1;
            permit.send(chunk);
            partial.1 = true;
        }
    }

    pub(super) fn take_reader(&self) -> Option<mpsc::Receiver<QueuedChunk>> {
        crate::sync::locked(&self.rx).take()
    }

    pub(super) fn claim<'a>(&'a self, pool: &'a Pool) -> io::Result<SessionGuard<'a>> {
        let mut state = crate::sync::locked(&self.state);
        if self.reader_closed.is_cancelled() {
            return Err(closed());
        }
        state.connected = true;
        Ok(SessionGuard { pool, lane: self })
    }

    pub(super) fn close(&self, state: &mut State) {
        self.end_upload();
        self.reader_closed.cancel();
        crate::sync::locked(&self.rx).take();
        state.pending.clear();
        state.pending_bytes = 0;
        state.upload_auth.clear();
    }

    pub(super) fn fail(&self) {
        let mut state = crate::sync::locked(&self.state);
        // 不把不完整的上行当作可以继续下行的正常 EOF。
        self.failed.cancel();
        self.close(&mut state);
    }

    pub(super) fn bind_upload_auth(&self, state: &mut State, auth: &AuthSlot) {
        if !auth.pending() {
            return;
        }
        if self.authenticated.is_cancelled() {
            auth.release();
        } else if !self.reader_closed.is_cancelled() {
            let weak = auth.downgrade();
            state
                .upload_auth
                .retain(|slot| AuthSlot::upgrade(slot).is_some_and(|slot| slot.pending()));
            if !state.upload_auth.iter().any(|slot| slot.ptr_eq(&weak)) {
                state.upload_auth.push(weak);
            }
        }
    }

    pub(super) fn finish_auth(&self) {
        let mut state = crate::sync::locked(&self.state);
        for weak in state.upload_auth.drain(..) {
            if let Some(auth) = AuthSlot::upgrade(&weak) {
                auth.release();
            }
        }
        self.authenticated.cancel();
    }

    pub(super) fn attach_upload(&self, auth: &AuthSlot) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if self.reader_closed.is_cancelled()
            || state.upload_attached
            || state.next_seq != 0
            || !state.pending.is_empty()
        {
            return false;
        }
        state.upload_attached = true;
        self.bind_upload_auth(&mut state, auth);
        true
    }

    pub(super) fn end_upload(&self) {
        // 丢弃最后一个sender使下行reader在排空后读到EOF。
        crate::sync::locked(&self.tx).take();
    }
}

pub(super) const CHUNK_LIMIT: usize = 64 * 1024;

pub(super) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP会话已关闭")
}

pub(super) fn auth_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "XHTTP 认证超时")
}

pub(super) fn reserve(budget: &Arc<Semaphore>, size: usize) -> io::Result<OwnedSemaphorePermit> {
    let size = u32::try_from(size).map_err(|_| too_large())?;
    budget
        .clone()
        .try_acquire_many_owned(size)
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "XHTTP排队字节超预算"))
}

pub(super) struct PacketBody<'a> {
    pub(super) budget: &'a Arc<Semaphore>,
    pub(super) chunk: QueuedChunk,
    pub(super) limit: usize,
    pub(super) keep_body: bool,
    pub(super) body_len: usize,
}

impl<'a> PacketBody<'a> {
    pub(super) fn new(
        budget: &'a Arc<Semaphore>,
        xhttp: &Xhttp,
        headers: &HeaderMap,
    ) -> io::Result<Self> {
        let placement = xhttp.uplink_data_placement.as_str();
        let mut body = Self {
            budget,
            chunk: (Vec::new(), reserve(budget, 1)?),
            limit: xhttp.sc_max_each_post_bytes as usize,
            keep_body: !matches!(placement, "header" | "cookie"),
            body_len: 0,
        };
        if matches!(placement, "auto" | "header") {
            body.decode(&encoded_headers(xhttp, headers)?)?;
        }
        if matches!(placement, "auto" | "cookie") {
            body.decode(&encoded_cookies(xhttp, headers)?)?;
        }
        Ok(body)
    }

    pub(super) fn grow(&mut self, size: usize) -> io::Result<()> {
        let total = self
            .chunk
            .0
            .len()
            .checked_add(size)
            .filter(|n| *n <= self.limit)
            .ok_or_else(too_large)?;
        if total > self.chunk.0.capacity() {
            let held = self.chunk.1.num_permits();
            let target = total.max(self.chunk.0.capacity().saturating_mul(2).min(self.limit));
            let permit = reserve(self.budget, target.saturating_sub(held))
                .or_else(|_| reserve(self.budget, total.saturating_sub(held)))?;
            self.chunk
                .0
                .reserve_exact((held + permit.num_permits()).max(total) - self.chunk.0.len());
            self.chunk.1.merge(permit);
        }
        Ok(())
    }

    pub(super) fn decode(&mut self, encoded: &str) -> io::Result<()> {
        let size = encoded.len() / 4 * 3 + (encoded.len() % 4) * 3 / 4;
        self.grow(size)?;
        let start = self.chunk.0.len();
        self.chunk.0.resize(start + size, 0);
        let written = URL_SAFE_NO_PAD
            .decode_slice(encoded, &mut self.chunk.0[start..])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XHTTP上行数据base64非法"))?;
        self.chunk.0.truncate(start + written);
        Ok(())
    }

    pub(super) fn prepare(&mut self, size: usize) -> io::Result<()> {
        self.body_len = self
            .body_len
            .checked_add(size)
            .filter(|n| *n <= self.limit)
            .ok_or_else(too_large)?;
        if self.keep_body {
            self.grow(size)?;
        }
        Ok(())
    }

    pub(super) fn append(&mut self, mut bytes: impl Buf) -> io::Result<()> {
        self.prepare(bytes.remaining())?;
        if self.keep_body {
            while bytes.has_remaining() {
                let chunk = bytes.chunk();
                self.chunk.0.extend_from_slice(chunk);
                let len = chunk.len();
                bytes.advance(len);
            }
        }
        Ok(())
    }
}

pub(super) async fn drive_upload(
    lane: &Session,
    deadline: Instant,
    upload: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    struct EndUpload<'a>(&'a Session);
    impl Drop for EndUpload<'_> {
        fn drop(&mut self) {
            self.0.end_upload();
        }
    }
    let _end = EndUpload(lane);
    tokio::pin!(upload);
    tokio::select! {
        biased;
        _ = lane.reader_closed.cancelled() => Ok(()),
        _ = lane.authenticated.cancelled() => {
            tokio::select! {
                biased;
                _ = lane.reader_closed.cancelled() => Ok(()),
                result = &mut upload => result,
            }
        }
        _ = tokio::time::sleep_until(deadline) => Err(auth_timeout()),
        result = &mut upload => result,
    }
}
