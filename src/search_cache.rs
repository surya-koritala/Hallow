//! Optional local `NVMe` disk range cache for Cold Lake archive search (`[search].cache_dir`).
//!
//! - Keyed by `(object_path, etag, range_start, range_end)` via SHA-256.
//! - True least-recently-used (LRU) eviction bounded by `cache_max_bytes`.
//! - Safe across process restarts (reconstructs LRU state from on-disk `mtime` and cleans up
//!   stale temp files) and concurrent searches (atomic temp-file + rename writes, lock-free reads).
//! - All cached files are created with mode `0600` (owner read/write only) and cache directories
//!   with mode `0700`, because cached ranges contain log/telemetry data.

use bytes::Bytes;
use ring::digest;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ENTRY_MAGIC: &[u8; 4] = b"HLC1";
const ENTRY_HEADER_LEN: usize = 4 + 8 + 32; // magic + payload_len (u64) + key_hash (32B)

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
struct CacheEntry {
    path: PathBuf,
    size: u64,
    stamp: u64,
}

#[derive(Debug)]
struct LruState {
    entries: HashMap<String, CacheEntry>,
    order: BTreeSet<(u64, String)>,
    total_bytes: u64,
    next_stamp: u64,
}

/// Persistent, crash-safe, concurrent local disk LRU cache for object byte ranges.
#[derive(Debug)]
pub struct DiskRangeCache {
    root: PathBuf,
    max_bytes: u64,
    state: Mutex<LruState>,
}

impl DiskRangeCache {
    /// Open or create a [`DiskRangeCache`] at `root` capped at `max_bytes`.
    ///
    /// Reconstructs LRU ordering from existing valid cache files on disk, cleans up any leftover
    /// `.tmp` files from interrupted writes, and immediately evicts oldest entries if existing
    /// disk usage exceeds `max_bytes`.
    ///
    /// # Errors
    /// Returns an error string if the cache directory cannot be created or accessed.
    pub fn open(root: impl AsRef<Path>, max_bytes: u64) -> Result<Self, String> {
        let root = root.as_ref().to_path_buf();
        create_dir_0700(&root)?;

        let mut recovered: Vec<(u128, String, PathBuf, u64)> = Vec::new();
        let mut total_bytes = 0u64;

        if let Ok(shards) = fs::read_dir(&root) {
            for shard_entry in shards.flatten() {
                let shard_path = shard_entry.path();
                if !shard_path.is_dir() {
                    continue;
                }
                let Ok(files) = fs::read_dir(&shard_path) else {
                    continue;
                };
                for file_entry in files.flatten() {
                    let path = file_entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
                    {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    let Some(key_hex) = name.strip_suffix(".hlc") else {
                        continue;
                    };
                    if key_hex.len() != 64 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    let Ok(meta) = file_entry.metadata() else {
                        continue;
                    };
                    let size = meta.len();
                    if size < ENTRY_HEADER_LEN as u64 {
                        let _ = fs::remove_file(&path);
                        continue;
                    }
                    let mtime_ns = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map_or(0, |d| d.as_nanos());
                    total_bytes = total_bytes.saturating_add(size);
                    recovered.push((mtime_ns, key_hex.to_owned(), path, size));
                }
            }
        }

        // Oldest mtime gets lowest stamp so LRU eviction starts with the oldest entries across restarts.
        recovered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut entries = HashMap::with_capacity(recovered.len());
        let mut order = BTreeSet::new();
        let mut next_stamp = 1u64;
        for (_, key_hex, path, size) in recovered {
            let stamp = next_stamp;
            next_stamp = next_stamp.saturating_add(1);
            order.insert((stamp, key_hex.clone()));
            entries.insert(key_hex, CacheEntry { path, size, stamp });
        }

        let cache = Self {
            root,
            max_bytes,
            state: Mutex::new(LruState {
                entries,
                order,
                total_bytes,
                next_stamp,
            }),
        };
        cache.evict_if_needed();
        Ok(cache)
    }

    /// Look up a cached byte range for `(object_path, etag, start..end)`.
    ///
    /// Returns `Some(Bytes)` on a verified hit (updating LRU recency in memory and on disk), or
    /// `None` on a miss or corrupt/concurrently-evicted entry.
    pub fn get(&self, object_path: &str, etag: &str, start: u64, end: u64) -> Option<Bytes> {
        let (key_hash, key_hex) = compute_cache_key(object_path, etag, start, end);
        let path = self.entry_path(&key_hex);
        let mut file = File::open(&path).ok()?;
        let mut raw = Vec::new();
        if file.read_to_end(&mut raw).is_err() {
            return None;
        }
        let Some(payload) = verify_and_extract_payload(&raw, &key_hash) else {
            let _ = fs::remove_file(&path);
            self.remove_from_index(&key_hex);
            return None;
        };
        let file_size = raw.len() as u64;
        // Best-effort mtime touch so LRU recency survives process restarts.
        let _ = file.set_modified(SystemTime::now());
        self.touch_entry(&key_hex, path, file_size);
        Some(Bytes::from(payload))
    }

    /// Store a verified byte range for `(object_path, etag, start..end)` atomically with mode `0600`
    /// and evict least-recently-used entries until total cached size is within `max_bytes`.
    pub fn put(&self, object_path: &str, etag: &str, start: u64, end: u64, data: &[u8]) {
        let entry_size = (ENTRY_HEADER_LEN as u64).saturating_add(data.len() as u64);
        if self.max_bytes == 0 || entry_size > self.max_bytes {
            return;
        }
        let (key_hash, key_hex) = compute_cache_key(object_path, etag, start, end);
        let shard_dir = self.root.join(&key_hex[..2]);
        if create_dir_0700(&shard_dir).is_err() {
            return;
        }
        let final_path = shard_dir.join(format!("{key_hex}.hlc"));
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = shard_dir.join(format!(".{key_hex}.{}.{seq}.tmp", std::process::id()));

        let write_ok = write_entry_0600(&tmp_path, &key_hash, data)
            .and_then(|()| fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string()));
        if write_ok.is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }

        self.touch_entry(&key_hex, final_path, entry_size);
        self.evict_if_needed();
    }

    /// Current tracked disk bytes in this cache instance.
    pub fn total_bytes(&self) -> u64 {
        self.state.lock().map_or(0, |guard| guard.total_bytes)
    }

    fn entry_path(&self, key_hex: &str) -> PathBuf {
        self.root.join(&key_hex[..2]).join(format!("{key_hex}.hlc"))
    }

    fn touch_entry(&self, key_hex: &str, path: PathBuf, size: u64) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        let stamp = st.next_stamp;
        st.next_stamp = st.next_stamp.saturating_add(1);
        if let Some(existing) = st.entries.get_mut(key_hex) {
            let old_stamp = existing.stamp;
            let old_size = existing.size;
            existing.stamp = stamp;
            existing.size = size;
            st.order.remove(&(old_stamp, key_hex.to_owned()));
            st.order.insert((stamp, key_hex.to_owned()));
            st.total_bytes = st.total_bytes.saturating_sub(old_size).saturating_add(size);
        } else {
            st.order.insert((stamp, key_hex.to_owned()));
            st.entries
                .insert(key_hex.to_owned(), CacheEntry { path, size, stamp });
            st.total_bytes = st.total_bytes.saturating_add(size);
        }
    }

    fn remove_from_index(&self, key_hex: &str) {
        let Ok(mut st) = self.state.lock() else {
            return;
        };
        if let Some(existing) = st.entries.remove(key_hex) {
            st.order.remove(&(existing.stamp, key_hex.to_owned()));
            st.total_bytes = st.total_bytes.saturating_sub(existing.size);
        }
    }

    fn evict_if_needed(&self) {
        let to_remove: Vec<PathBuf> = {
            let Ok(mut st) = self.state.lock() else {
                return;
            };
            let mut doomed = Vec::new();
            while st.total_bytes > self.max_bytes {
                let Some((_, oldest_key)) = st.order.pop_first() else {
                    st.total_bytes = 0;
                    break;
                };
                if let Some(entry) = st.entries.remove(&oldest_key) {
                    st.total_bytes = st.total_bytes.saturating_sub(entry.size);
                    doomed.push(entry.path);
                }
            }
            doomed
        };
        for path in to_remove {
            let _ = fs::remove_file(path);
        }
    }
}

fn compute_cache_key(object_path: &str, etag: &str, start: u64, end: u64) -> ([u8; 32], String) {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(&(object_path.len() as u64).to_le_bytes());
    ctx.update(object_path.as_bytes());
    ctx.update(&(etag.len() as u64).to_le_bytes());
    ctx.update(etag.as_bytes());
    ctx.update(&start.to_le_bytes());
    ctx.update(&end.to_le_bytes());
    let hash = ctx.finish();
    let mut raw = [0u8; 32];
    raw.copy_from_slice(hash.as_ref());
    let hex = encode_hex_lower(&raw);
    (raw, hex)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn verify_and_extract_payload(raw: &[u8], expected_hash: &[u8; 32]) -> Option<Vec<u8>> {
    if raw.len() < ENTRY_HEADER_LEN || &raw[..4] != ENTRY_MAGIC {
        return None;
    }
    let len_bytes: [u8; 8] = raw[4..12].try_into().ok()?;
    let payload_len = usize::try_from(u64::from_le_bytes(len_bytes)).ok()?;
    if raw.len() != ENTRY_HEADER_LEN.checked_add(payload_len)? {
        return None;
    }
    if &raw[12..44] != expected_hash {
        return None;
    }
    Some(raw[ENTRY_HEADER_LEN..].to_vec())
}

fn write_entry_0600(path: &Path, key_hash: &[u8; 32], data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed creating cache temp file: {e}"))?;
    file.write_all(ENTRY_MAGIC)
        .map_err(|e| format!("cache write magic failed: {e}"))?;
    file.write_all(&(data.len() as u64).to_le_bytes())
        .map_err(|e| format!("cache write len failed: {e}"))?;
    file.write_all(key_hash)
        .map_err(|e| format!("cache write hash failed: {e}"))?;
    file.write_all(data)
        .map_err(|e| format!("cache write payload failed: {e}"))?;
    file.flush()
        .map_err(|e| format!("cache flush failed: {e}"))?;
    Ok(())
}

fn create_dir_0700(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|e| format!("failed creating search cache dir '{}': {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let perms = fs::Permissions::from_mode(0o700);
        let _ = fs::set_permissions(dir, perms);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    static CACHE_TMP_ID: AtomicUsize = AtomicUsize::new(0);

    fn fresh_cache_dir(tag: &str) -> PathBuf {
        let id = CACHE_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hallow-scache-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn cache_key_isolation_permissions_0600_lru_eviction_and_restart_recovery() {
        let dir = fresh_cache_dir("lru-restart");
        // Capacity fits 2 entries of ~100 bytes each (header=44B + payload=64B = 108B -> 216B <= 250B, 3rd triggers eviction).
        let cache = DiskRangeCache::open(&dir, 250).unwrap();

        let p1 = vec![b'A'; 64];
        let p2 = vec![b'B'; 64];
        let p3 = vec![b'C'; 64];

        cache.put("logs/f1.parquet", "etag-1", 0, 64, &p1);
        cache.put("logs/f2.parquet", "etag-1", 0, 64, &p2);

        // Verify exact 0600 file permissions on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let (_, hex1) = compute_cache_key("logs/f1.parquet", "etag-1", 0, 64);
            let mode = fs::metadata(cache.entry_path(&hex1))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "cache file must have 0600 permissions");
        }

        // ETag or range mismatch MUST be a miss (never stale data!).
        assert!(cache.get("logs/f1.parquet", "etag-2", 0, 64).is_none());
        assert!(cache.get("logs/f1.parquet", "etag-1", 0, 32).is_none());

        // Touch f1 so f2 becomes least recently used.
        assert_eq!(
            cache
                .get("logs/f1.parquet", "etag-1", 0, 64)
                .unwrap()
                .as_ref(),
            p1.as_slice()
        );

        // Insert f3 -> evicts f2 (LRU), keeps f1 and f3!
        cache.put("logs/f3.parquet", "etag-1", 0, 64, &p3);
        assert!(cache.get("logs/f2.parquet", "etag-1", 0, 64).is_none());
        assert_eq!(
            cache
                .get("logs/f1.parquet", "etag-1", 0, 64)
                .unwrap()
                .as_ref(),
            p1.as_slice()
        );
        assert_eq!(
            cache
                .get("logs/f3.parquet", "etag-1", 0, 64)
                .unwrap()
                .as_ref(),
            p3.as_slice()
        );
        assert!(cache.total_bytes() <= 250);

        // Plant a leftover .tmp crash file and restart the cache with a smaller limit (150B).
        let shard = dir.join("ab");
        fs::create_dir_all(&shard).unwrap();
        let stale_tmp = shard.join(".deadbeef.123.0.tmp");
        fs::write(&stale_tmp, b"partial").unwrap();

        drop(cache);
        let reopened = DiskRangeCache::open(&dir, 150).unwrap();
        assert!(
            !stale_tmp.exists(),
            "stale .tmp files must be cleaned on open"
        );
        assert!(reopened.total_bytes() <= 150);

        // Corrupt entry on disk is safely detected, removed, and treated as a miss.
        let (_, hex3) = compute_cache_key("logs/f3.parquet", "etag-1", 0, 64);
        let p3_path = reopened.entry_path(&hex3);
        if p3_path.exists() {
            fs::write(&p3_path, b"corrupted").unwrap();
            assert!(reopened.get("logs/f3.parquet", "etag-1", 0, 64).is_none());
            assert!(!p3_path.exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_threads_reading_and_writing_same_cache_dir_safely() {
        let dir = fresh_cache_dir("concurrent");
        let cache = Arc::new(DiskRangeCache::open(&dir, 16 * 1024).unwrap());

        let mut handles = Vec::new();
        for t in 0..8usize {
            let c = Arc::clone(&cache);
            handles.push(std::thread::spawn(move || {
                for i in 0..40usize {
                    // All threads write the same bytes to a shared path, as for a real file.
                    let path = format!("logs/shard_{}.parquet", i % 12);
                    let payload = vec![u8::try_from(i % 12 + 1).unwrap(); 128];
                    c.put(&path, "e1", 0, 128, &payload);
                    if let Some(got) = c.get(&path, "e1", 0, 128) {
                        assert_eq!(got.as_ref(), payload.as_slice());
                    }
                    let unique = format!("logs/t{t}_{i}.parquet");
                    c.put(&unique, "e1", 0, 128, &payload);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(cache.total_bytes() <= 16 * 1024);

        let _ = fs::remove_dir_all(&dir);
    }
}
