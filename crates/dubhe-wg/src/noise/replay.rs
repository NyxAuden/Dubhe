//! RFC 6479 2048-bit 滑动抗重放窗口（WireGuard §5.4.6）。
//!
//! 严格两阶段接口：`check` 用于在 AEAD 解密前快速过滤明显重放/越界计数，
//! `mark` 仅在 AEAD 认证成功后推进窗口，避免未认证报文污染高水位。

/// WireGuard `REJECT_AFTER_MESSAGES = 2^64 - 2^13 - 1`。
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
/// WireGuard `REKEY_AFTER_MESSAGES = 2^60`。
pub(crate) const REKEY_AFTER_MESSAGES: u64 = 1 << 60;

const WORD_BITS: usize = 64;
const RING_WORDS: usize = 32; // 32 * 64 = 2048 bits
const WINDOW_SIZE: u64 = (WORD_BITS * RING_WORDS) as u64;
const RING_MASK: usize = RING_WORDS - 1;

pub(crate) struct ReplayWindow {
    last: u64,
    initialized: bool,
    bitmap: [u64; RING_WORDS],
}

impl ReplayWindow {
    pub(crate) fn new() -> Self {
        Self {
            last: 0,
            initialized: false,
            bitmap: [0u64; RING_WORDS],
        }
    }

    /// 检查 `counter` 是否允许进入 AEAD 解密（不修改窗口状态）。
    pub(crate) fn check(&self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if !self.initialized || counter > self.last {
            return true;
        }
        let diff = self.last - counter;
        if diff >= WINDOW_SIZE {
            return false;
        }
        let word = ((counter >> 6) as usize) & RING_MASK;
        let bit = 1u64 << (counter & 63);
        (self.bitmap[word] & bit) == 0
    }

    /// 仅在 AEAD 认证通过后调用，登记 `counter` 并推进滑动窗口。
    pub(crate) fn mark(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.last = counter;
            let word = ((counter >> 6) as usize) & RING_MASK;
            self.bitmap[word] = 1u64 << (counter & 63);
            return true;
        }
        if counter > self.last {
            let cur_word = counter >> 6;
            let last_word = self.last >> 6;
            let word_diff = cur_word - last_word;
            if word_diff >= RING_WORDS as u64 {
                self.bitmap = [0u64; RING_WORDS];
            } else {
                for step in 1..=word_diff {
                    let idx = ((last_word + step) as usize) & RING_MASK;
                    self.bitmap[idx] = 0;
                }
            }
            self.last = counter;
        }
        let word = ((counter >> 6) as usize) & RING_MASK;
        self.bitmap[word] |= 1u64 << (counter & 63);
        true
    }
}
