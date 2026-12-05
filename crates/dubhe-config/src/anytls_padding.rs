//! AnyTLS padding 文本方案的纯语法与资源上限校验（不依赖 MD5 摘要）。

use std::{collections::HashMap, io};

const HEADER: usize = 7;
const MAX_FRAME: usize = u16::MAX as usize;
const MAX_SIZE: usize = 256 * 1024;
const MAX_GENERATED: usize = 1024 * 1024;
const MAX_ITEMS: usize = 128;
const MAX_TOTAL_ITEMS: usize = 4096;

#[derive(Clone, Copy, Debug)]
enum Item {
    Range(usize),
    Check,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "AnyTLS padding方案无效或超出资源上限",
    )
}

/// 校验 AnyTLS padding 文本方案语法、范围与最坏生成字节预算。
pub fn validate_scheme(raw: &str) -> io::Result<()> {
    if raw.is_empty() || raw.len() > MAX_FRAME {
        return Err(invalid());
    }
    let fields: HashMap<_, _> = raw
        .split('\n')
        .filter_map(|line| line.split_once('='))
        .collect();
    let _stop = fields
        .get("stop")
        .ok_or_else(invalid)?
        .parse::<i64>()
        .map_err(|_| invalid())? as u32;
    let mut first_zero: Option<Item> = None;
    let mut total = 0usize;
    for (key, value) in fields {
        let Ok(packet) = key.parse::<u32>() else {
            continue;
        };
        if packet.to_string() != key {
            continue;
        }
        let mut items = Vec::new();
        let mut maximum = 0usize;
        for item in value.split(',') {
            if item == "c" {
                items.push(Item::Check);
            } else if let Some((minimum, maximum_text)) = item.split_once('-') {
                let (Ok(mut min), Ok(mut max)) =
                    (minimum.parse::<i64>(), maximum_text.parse::<i64>())
                else {
                    continue;
                };
                if min > max {
                    std::mem::swap(&mut min, &mut max);
                }
                if min <= 0 || max <= 0 {
                    continue;
                }
                if max > MAX_SIZE as i64 {
                    return Err(invalid());
                }
                let max = max as usize;
                maximum = maximum
                    .checked_add(max + (max.div_ceil(MAX_FRAME)) * HEADER)
                    .ok_or_else(invalid)?;
                if maximum > MAX_GENERATED {
                    return Err(invalid());
                }
                items.push(Item::Range(max));
            }
            if items.len() > MAX_ITEMS {
                return Err(invalid());
            }
        }
        total += items.len();
        if total > MAX_TOTAL_ITEMS {
            return Err(invalid());
        }
        if packet == 0
            && let Some(first) = items.first().copied()
        {
            first_zero = Some(first);
        }
    }
    if let Some(Item::Range(max)) = first_zero
        && max > MAX_FRAME
    {
        return Err(invalid());
    }
    Ok(())
}
