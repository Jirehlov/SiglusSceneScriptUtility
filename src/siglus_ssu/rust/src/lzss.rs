const INDEX_BITS: usize = 12;
const LENGTH_BITS: usize = 16 - INDEX_BITS;
const BREAK_EVEN: usize = 1;
const LOOK_AHEAD: usize = (1 << LENGTH_BITS) + BREAK_EVEN;
const WINDOW_SIZE: usize = 1 << INDEX_BITS;

const ROOT_NODE: usize = WINDOW_SIZE;
const UNUSED_NODE: usize = WINDOW_SIZE + 1;

struct LzssTree {
    parents: Box<[u16; WINDOW_SIZE + 2]>,
    children: Box<[[u16; 2]; WINDOW_SIZE + 2]>,
}

impl LzssTree {
    fn new() -> Self {
        let mut parents = Box::new([UNUSED_NODE as u16; WINDOW_SIZE + 2]);
        let mut children = Box::new([[UNUSED_NODE as u16; 2]; WINDOW_SIZE + 2]);
        parents[0] = ROOT_NODE as u16;
        parents[ROOT_NODE] = 0;
        children[ROOT_NODE][1] = 0;
        Self { parents, children }
    }

    #[inline(never)]
    fn connect(&mut self, target: usize) -> Option<usize> {
        let [left, right] = self.children[target];
        if left == UNUSED_NODE as u16 || right == UNUSED_NODE as u16 {
            self.attach(target, left.min(right) as usize);
            self.parents[target] = UNUSED_NODE as u16;
            return None;
        }
        let mut next = left as usize;
        while self.children[next][1] != UNUSED_NODE as u16 {
            next = self.children[next][1] as usize;
        }
        self.attach(next, self.children[next][0] as usize);
        self.replace(target, next);
        Some(next)
    }

    fn attach(&mut self, target: usize, next: usize) {
        let parent = self.parents[target];
        self.parents[next] = parent;
        let children = &mut self.children[parent as usize];
        children[usize::from(children[1] == target as u16)] = next as u16;
    }

    #[inline(never)]
    fn replace(&mut self, target: usize, next: usize) {
        self.attach(target, next);
        let children = self.children[target];
        self.children[next] = children;
        self.parents[children[0] as usize] = next as u16;
        self.parents[children[1] as usize] = next as u16;
        self.parents[target] = UNUSED_NODE as u16;
    }

    fn additional_connect(
        &mut self,
        target: usize,
        next: usize,
        goes_right: bool,
    ) -> (bool, usize) {
        let child = &mut self.children[target][usize::from(goes_right)];
        if *child != UNUSED_NODE as u16 {
            return (false, *child as usize);
        }
        *child = next as u16;
        self.parents[next] = target as u16;
        self.children[next] = [UNUSED_NODE as u16; 2];
        (true, target)
    }
}

struct LzssTreeFind<'a> {
    src: &'a [u8],
    src_index: usize,
    tree: LzssTree,
    previous_match_distance: usize,
    first_keys: Box<[u64; WINDOW_SIZE]>,
    prefix_roots: Vec<u16>,
}

impl<'a> LzssTreeFind<'a> {
    fn new(src: &'a [u8]) -> Self {
        let mut first_keys = Box::new([0; WINDOW_SIZE]);
        first_keys[0] = src
            .first_chunk::<8>()
            .copied()
            .map_or(0, u64::from_be_bytes);
        Self {
            src,
            src_index: 0,
            tree: LzssTree::new(),
            previous_match_distance: 0,
            first_keys,
            prefix_roots: if src.len() >= WINDOW_SIZE {
                vec![UNUSED_NODE as u16; 1 << 16]
            } else {
                Vec::new()
            },
        }
    }

    fn replace_match(&mut self, slot: usize, next: usize) {
        let first = self.first_keys[slot];
        self.first_keys[next] = first;
        if let Some(root) = self.prefix_roots.get_mut((first >> 48) as usize)
            && *root == slot as u16
        {
            *root = next as u16;
        }
        self.tree.replace(slot, next);
    }

    #[inline(always)]
    fn proc<const TRACK_MATCH: bool>(&mut self) -> (usize, usize) {
        self.src_index += 1;
        let window_top = self.src_index % WINDOW_SIZE;
        if self.tree.parents[window_top] != UNUSED_NODE as u16 {
            let promoted = self.tree.connect(window_top);
            let prefix = (self.first_keys[window_top] >> 48) as usize;
            let mut replacement = UNUSED_NODE;
            if let Some(slot) = promoted {
                let next_prefix = (self.first_keys[slot] >> 48) as usize;
                if next_prefix == prefix {
                    replacement = slot;
                } else {
                    self.prefix_roots[next_prefix] = UNUSED_NODE as u16;
                }
            }
            let root = &mut self.prefix_roots[prefix];
            if *root == window_top as u16 {
                *root = replacement as u16;
            }
        }

        let mut target = self.tree.children[ROOT_NODE][1] as usize;
        let mut match_size = 0;
        let mut match_target = window_top;

        let source = &self.src[self.src_index..];
        let count = LOOK_AHEAD.min(source.len());
        let source = &source[..count];
        let distance = self.previous_match_distance;
        if count == LOOK_AHEAD && distance != 0 {
            let candidate = self.src_index - distance;
            let slot = candidate % WINDOW_SIZE;
            if self.src[candidate + LOOK_AHEAD - 1] == source[LOOK_AHEAD - 1]
                && self.tree.parents[slot] != UNUSED_NODE as u16
            {
                self.replace_match(slot, window_top);
                return (LOOK_AHEAD, slot);
            }
        }
        self.previous_match_distance = 0;

        let key = source.first_chunk::<LOOK_AHEAD>().map(|source| {
            (
                u64::from_be_bytes(source[..8].try_into().unwrap()),
                u64::from_be_bytes(source[8..16].try_into().unwrap()),
                source[16],
            )
        });

        if let Some((first, _, _)) = key {
            self.first_keys[window_top] = first;
            if !self.prefix_roots.is_empty() {
                let prefix = first >> 48;
                let root = &mut self.prefix_roots[prefix as usize];
                if *root == UNUSED_NODE as u16 {
                    loop {
                        let other = self.first_keys[target] >> 48;
                        if prefix == other {
                            *root = target as u16;
                            break;
                        }
                        let (done, child) =
                            self.tree
                                .additional_connect(target, window_top, prefix > other);
                        if done {
                            *root = window_top as u16;
                            return (0, window_top);
                        }
                        target = child;
                    }
                } else {
                    target = *root as usize;
                }
            }
        }
        loop {
            let (matched, goes_right) = if let Some((first, second, last)) = key {
                let other = self.first_keys[target];
                if first != other {
                    let prefix = if TRACK_MATCH {
                        ((first ^ other).leading_zeros() / 8) as usize
                    } else {
                        0
                    };
                    (prefix, first > other)
                } else {
                    let offset = self.src_index.wrapping_sub(target) % WINDOW_SIZE;
                    let candidate_start = self.src_index.wrapping_sub(offset);
                    let candidate = self.src[candidate_start..]
                        .first_chunk::<LOOK_AHEAD>()
                        .unwrap();
                    let other = u64::from_be_bytes(candidate[8..16].try_into().unwrap());
                    if second != other {
                        let prefix = if TRACK_MATCH {
                            8 + ((second ^ other).leading_zeros() / 8) as usize
                        } else {
                            0
                        };
                        (prefix, second > other)
                    } else if last != candidate[16] {
                        (16, last > candidate[16])
                    } else {
                        (LOOK_AHEAD, false)
                    }
                }
            } else {
                let offset = self.src_index.wrapping_sub(target) % WINDOW_SIZE;
                let candidate_start = self.src_index.wrapping_sub(offset);
                let candidate = &self.src[candidate_start..candidate_start + count];
                match source.iter().zip(candidate).position(|(a, b)| a != b) {
                    Some(index) => (index, source[index] > candidate[index]),
                    None => (count, false),
                }
            };

            if matched == count {
                if count == LOOK_AHEAD {
                    self.previous_match_distance =
                        self.src_index.wrapping_sub(target) % WINDOW_SIZE;
                }
                self.replace_match(target, window_top);
                return (matched, target);
            }
            if TRACK_MATCH && matched > match_size {
                match_size = matched;
                match_target = target;
            }

            let (done, new_target) = self.tree.additional_connect(target, window_top, goes_right);
            if done {
                break;
            }
            target = new_target;
        }
        (match_size, match_target)
    }
}

pub fn pack(src: &[u8], suppress_empty_tail_group: bool) -> Result<Vec<u8>, String> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    let org_size = u32::try_from(src.len()).map_err(|_| "LZSS source size exceeds 32 bits")?;

    let mut tree_find = LzssTreeFind::new(src);

    let mut pack_buf = Vec::with_capacity((src.len() / 3).clamp(8, 1 << 20));
    pack_buf.resize(8, 0);
    let mut pack_data = [0u8; 1 + 2 * 8];
    pack_data[0] = 1;
    pack_data[1] = src[0];
    let mut pack_bit = 2u8;
    let mut pack_data_count = 2usize;
    let mut replace_cnt = 1usize;

    loop {
        if replace_cnt >= src.len() - tree_find.src_index {
            if pack_data_count > 1 || !suppress_empty_tail_group {
                pack_buf.extend_from_slice(&pack_data[..pack_data_count]);
            }
            break;
        }
        for _ in 1..replace_cnt {
            tree_find.proc::<false>();
        }
        let (match_size, match_target) = tree_find.proc::<true>();

        if match_size <= BREAK_EVEN {
            replace_cnt = 1;
            pack_data[0] |= pack_bit;
            pack_data[pack_data_count] = src[tree_find.src_index];
            pack_data_count += 1;
        } else {
            replace_cnt = match_size;
            let offset = (tree_find.src_index.wrapping_sub(match_target)) % WINDOW_SIZE;
            let tok = (offset << LENGTH_BITS) | (match_size - BREAK_EVEN - 1);
            pack_data[pack_data_count] = tok as u8;
            pack_data[pack_data_count + 1] = (tok >> 8) as u8;
            pack_data_count += 2;
        }

        pack_bit <<= 1;

        if pack_bit == 0 {
            pack_buf.extend_from_slice(&pack_data[..pack_data_count]);
            pack_bit = 1;
            pack_data_count = 1;
            pack_data[0] = 0;
        }
    }

    let pack_buf_size =
        u32::try_from(pack_buf.len()).map_err(|_| "LZSS packed size exceeds 32 bits")?;
    pack_buf[0..4].copy_from_slice(&pack_buf_size.to_le_bytes());
    pack_buf[4..8].copy_from_slice(&org_size.to_le_bytes());

    Ok(pack_buf)
}

pub(super) fn copy_match(out: &mut [u8], pos: usize, off: usize, len: usize) {
    let start = pos - off;
    if off >= len {
        out.copy_within(start..start + 16, pos);
        if len > 16 {
            out.copy_within(start + 16..start + len, pos + 16);
        }
    } else if off == 1 {
        let b = out[start];
        out[pos..pos + len].fill(b);
    } else {
        let mut copied = 0;
        while copied < len {
            let take = (off + copied).min(len - copied);
            out.copy_within(start..start + take, pos + copied);
            copied += take;
        }
    }
}

pub fn unpack(src: &[u8], require_complete: bool) -> Result<Vec<u8>, String> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    if src.len() < 8 {
        return Err("lzss short".to_string());
    }

    let org = u32::from_le_bytes([src[4], src[5], src[6], src[7]]) as usize;
    let chunk = src.len().saturating_mul(4).min(1 << 20);
    let mut out = Vec::new();
    let mut pos = 0;
    let mut si = 8;

    while pos < org {
        let mut fl = *src.get(si).ok_or("lzss eof")?;
        si += 1;
        if out.len() - pos < 8 * LOOK_AHEAD {
            out.resize(pos + chunk.min(org - pos) + 8 * LOOK_AHEAD, 0);
        }
        for bit in 0..8 {
            if fl & 1 != 0 {
                out[pos] = *src.get(si).ok_or("lzss eof")?;
                si += 1;
                pos += 1;
            } else {
                let token = src[si..].first_chunk::<2>().ok_or("lzss eof")?;
                si += 2;
                let tok = usize::from(u16::from_le_bytes(*token));
                let off = tok >> LENGTH_BITS;
                let len = (tok & 0xf) + 2;
                if off == 0 {
                    return Err("lzss off0".to_string());
                }
                if off > pos {
                    return Err("lzss back".to_string());
                }
                if require_complete && len > org - pos {
                    return Err("lzss match exceeds output size".into());
                }
                copy_match(&mut out, pos, off, len);
                pos += len;
            }
            fl >>= 1;
            if pos >= org {
                if require_complete
                    && (fl != 0 || (si != src.len() && !(bit == 7 && src[si..] == [0])))
                {
                    return Err("lzss trailing data".into());
                }
                break;
            }
        }
    }

    out.truncate(org);
    Ok(out)
}
