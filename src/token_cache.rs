//! Opt-in on-disk token cache for the external account (Workload Identity Federation) path.
//!
//! Short-lived processes such as a Bazel credential helper each start with an empty in-memory
//! cache, so without this every invocation performs its own token exchange. The cache lets the
//! invocations of one job share a token, and a file lock makes processes that start together
//! perform a single exchange between them.
//!
//! Nothing here runs unless [`CACHE_DIR_ENV`] names a directory.

use crate::state::VALID_TOKEN_SLACK;
use crate::token_source::Token;
use anyhow::Context;
use rand::Rng;
use sha2::Digest;
use std::fs::TryLockError;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Directory to cache external account tokens in. Unset or empty means no cache.
///
/// The directory must be private to the workload that owns the credentials: tokens are written
/// there in plain text. It is created with mode 0700 if missing, and ignored if it is accessible
/// by other users.
pub const CACHE_DIR_ENV: &str = "DTOKENZ_CACHE_DIR";

const ENTRY_VERSION: u32 = 1;

/// Everything a cached token depends on. A token is only served for an identical key.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct CacheKey {
    /// What kind of token this is, e.g. `id_token`. Used in the file name.
    pub kind: String,
    /// The `audience` of the credential file: the workload identity pool provider.
    pub credential_audience: String,
    /// SHA-256 of the whole credential document.
    pub credential_sha256: String,
    /// The service account the token is minted as, if any.
    pub service_account: Option<String>,
    /// The audience of the token itself: the OAuth client id.
    pub token_audience: String,
    /// Requested scopes, sorted.
    pub scopes: Vec<String>,
}

impl CacheKey {
    fn digest(&self) -> String {
        fn field(hasher: &mut sha2::Sha256, value: &str) {
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value.as_bytes());
        }
        let mut hasher = sha2::Sha256::new();
        field(&mut hasher, &self.kind);
        field(&mut hasher, &self.credential_audience);
        field(&mut hasher, &self.credential_sha256);
        match &self.service_account {
            Some(account) => {
                hasher.update([1u8]);
                field(&mut hasher, account);
            }
            None => hasher.update([0u8]),
        }
        field(&mut hasher, &self.token_audience);
        hasher.update((self.scopes.len() as u64).to_le_bytes());
        for scope in &self.scopes {
            field(&mut hasher, scope);
        }
        hex::encode(hasher.finalize())
    }

    fn file_stem(&self) -> String {
        format!("dtokenz-wif-{}-{}", self.kind, self.digest())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CacheEntry {
    version: u32,
    key: CacheKey,
    token: String,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Left behind by a process whose fetch failed, so that processes queued behind it fail too
/// instead of each repeating the same doomed requests.
#[derive(serde::Serialize, serde::Deserialize)]
struct FailureMarker {
    failed_at: chrono::DateTime<chrono::Utc>,
    message: String,
}

/// A failed fetch attempt, and whether trying again could help.
#[derive(Debug)]
pub(crate) struct FetchFailure<E> {
    pub error: E,
    pub transient: bool,
}

impl<E> FetchFailure<E> {
    pub(crate) fn permanent(error: E) -> Self {
        Self {
            error,
            transient: false,
        }
    }
}

/// Timing of retries and of waiting on other processes. The defaults keep the worst case well
/// under the 30 seconds Bazel allows a credential helper.
#[derive(Clone, Debug)]
pub(crate) struct FetchPolicy {
    /// Wait before each retry of a transient failure; one retry per entry.
    pub retry_delays: Vec<Duration>,
    /// No retry starts once this much time has passed since the first attempt.
    pub retry_budget: Duration,
    /// How long to wait for another process that is fetching the same token.
    pub lock_timeout: Duration,
    pub lock_poll_interval: Duration,
    /// How long a recorded failure makes other callers fail without trying.
    pub failure_ttl: Duration,
}

impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            retry_delays: vec![
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4),
            ],
            retry_budget: Duration::from_secs(15),
            lock_timeout: Duration::from_secs(20),
            lock_poll_interval: Duration::from_millis(25),
            failure_ttl: Duration::from_secs(15),
        }
    }
}

/// Add up to 25% so that separate jobs throttled together do not retry together.
fn jittered(duration: Duration) -> Duration {
    duration.mul_f64(1.0 + rand::thread_rng().gen_range(0.0..0.25))
}

struct LockGuard(std::fs::File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("Creating directory {}", dir.display()))?;
    }
    let metadata = std::fs::metadata(dir)
        .with_context(|| format!("Fetching metadata from {}", dir.display()))?;
    if !metadata.is_dir() {
        anyhow::bail!("{} is not a directory", dir.display());
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!(
            "{} is accessible by other users (mode {:o}, expected 700)",
            dir.display(),
            mode
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
    anyhow::bail!(
        "cannot make {} private on this platform; the token cache is only supported on unix",
        dir.display()
    )
}

fn open_lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let text = cause.to_string();
        if !message.contains(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        source = cause.source();
    }
    message
}

#[derive(Clone, Debug)]
pub(crate) struct TokenCache {
    dir: PathBuf,
}

impl TokenCache {
    /// The cache named by [`CACHE_DIR_ENV`], if any. Does not touch the disk.
    pub(crate) fn from_env() -> Option<Self> {
        Self::from_env_value(std::env::var_os(CACHE_DIR_ENV))
    }

    fn from_env_value(value: Option<std::ffi::OsString>) -> Option<Self> {
        Self::new(PathBuf::from(value.filter(|dir| !dir.is_empty())?))
    }

    pub(crate) fn new(dir: PathBuf) -> Option<Self> {
        if !cfg!(unix) {
            tracing::warn!("Ignoring {CACHE_DIR_ENV}: the token cache is only supported on unix");
            return None;
        }
        if !dir.is_absolute() {
            tracing::warn!(
                "Ignoring {CACHE_DIR_ENV}: {} is not an absolute path",
                dir.display()
            );
            return None;
        }
        Some(Self { dir })
    }

    fn token_path(&self, key: &CacheKey) -> PathBuf {
        self.dir.join(format!("{}.json", key.file_stem()))
    }

    fn lock_path(&self, key: &CacheKey) -> PathBuf {
        self.dir.join(format!("{}.lock", key.file_stem()))
    }

    fn failure_path(&self, key: &CacheKey) -> PathBuf {
        self.dir.join(format!("{}.failed.json", key.file_stem()))
    }

    /// The cached token for exactly this key, unless it is missing, unreadable, or expires
    /// within the usual slack.
    fn load(&self, key: &CacheKey, now: chrono::DateTime<chrono::Utc>) -> Option<Token> {
        let path = self.token_path(key);
        let contents = std::fs::read(&path).ok()?;
        let entry: CacheEntry = match serde_json::from_slice(&contents) {
            Ok(entry) => entry,
            Err(e) => {
                tracing::debug!("Ignoring unreadable token cache {}: {}", path.display(), e);
                return None;
            }
        };
        if entry.version != ENTRY_VERSION || entry.key != *key || entry.token.is_empty() {
            tracing::debug!("Ignoring token cache {}: wrong key", path.display());
            return None;
        }
        if entry.expires_at <= now + VALID_TOKEN_SLACK {
            tracing::debug!(
                "Cached token in {} expires at {}; fetching a new one",
                path.display(),
                entry.expires_at
            );
            return None;
        }
        Some(Token {
            token: entry.token,
            expires_at: entry.expires_at,
        })
    }

    fn write_atomically(&self, path: &Path, value: &impl serde::Serialize) -> anyhow::Result<()> {
        // tempfile creates the file with mode 0600.
        let temp = tempfile::NamedTempFile::new_in(&self.dir)?;
        serde_json::to_writer(&temp, value)
            .with_context(|| format!("Serializing {}", path.display()))?;
        temp.persist(path)
            .with_context(|| format!("Writing {}", path.display()))?;
        Ok(())
    }

    fn store(&self, key: &CacheKey, token: &Token) -> anyhow::Result<()> {
        if token.expires_at <= chrono::Utc::now() + VALID_TOKEN_SLACK {
            return Ok(());
        }
        self.write_atomically(
            &self.token_path(key),
            &CacheEntry {
                version: ENTRY_VERSION,
                key: key.clone(),
                token: token.token.clone(),
                expires_at: token.expires_at,
            },
        )
    }

    fn record_failure(&self, key: &CacheKey, message: String) {
        let marker = FailureMarker {
            failed_at: chrono::Utc::now(),
            message,
        };
        if let Err(e) = self.write_atomically(&self.failure_path(key), &marker) {
            tracing::debug!("Could not record the failed token fetch: {e:#}");
        }
    }

    fn recent_failure(&self, key: &CacheKey, policy: &FetchPolicy) -> Option<String> {
        let contents = std::fs::read(self.failure_path(key)).ok()?;
        let marker: FailureMarker = serde_json::from_slice(&contents).ok()?;
        let age = (chrono::Utc::now() - marker.failed_at).to_std().ok()?;
        (age < policy.failure_ttl).then(|| {
            format!(
                "another dtokenz process failed to fetch this token {}s ago; not trying again \
                 for {}s: {}",
                age.as_secs(),
                policy.failure_ttl.saturating_sub(age).as_secs().max(1),
                marker.message
            )
        })
    }

    /// Return the cached token for `key`, or run `fetch` and cache what it returns.
    ///
    /// Callers in any number of processes are serialized by a file lock, so one of them fetches
    /// and the others read its result. `fetch` is given the attempt number, starting at 0, and
    /// is called again after a delay while its failures are transient and `policy` allows. Once
    /// it has failed for good, callers fail without fetching for `policy.failure_ttl`.
    ///
    /// If the cache directory is unusable, `fetch` runs once as if there were no cache.
    pub(crate) async fn get_or_fetch<E, F, Fut>(
        &self,
        key: &CacheKey,
        policy: &FetchPolicy,
        mut fetch: F,
    ) -> Result<Token, E>
    where
        E: std::error::Error + From<anyhow::Error> + Send + 'static,
        F: FnMut(u32) -> Fut + Send,
        Fut: Future<Output = Result<Token, FetchFailure<E>>> + Send,
    {
        let lock_file = match ensure_private_dir(&self.dir)
            .and_then(|()| Ok(open_lock_file(&self.lock_path(key))?))
        {
            Ok(file) => file,
            Err(e) => {
                tracing::warn!("Not using the token cache: {e:#}");
                return fetch(0).await.map_err(|failure| failure.error);
            }
        };

        let waiting_since = Instant::now();
        let _guard = loop {
            if let Some(token) = self.load(key, chrono::Utc::now()) {
                tracing::debug!("Using the cached {} from {}", key.kind, self.dir.display());
                return Ok(token);
            }
            if let Some(message) = self.recent_failure(key, policy) {
                return Err(E::from(anyhow::anyhow!(message)));
            }
            match lock_file.try_lock() {
                Ok(()) => break LockGuard(lock_file),
                Err(TryLockError::WouldBlock) => {
                    if waiting_since.elapsed() >= policy.lock_timeout {
                        return Err(E::from(anyhow::anyhow!(
                            "timed out after {}s waiting for another dtokenz process to fetch \
                             the {}",
                            policy.lock_timeout.as_secs(),
                            key.kind
                        )));
                    }
                    tokio::time::sleep(jittered(policy.lock_poll_interval)).await;
                }
                Err(TryLockError::Error(e)) => {
                    tracing::warn!("Not using the token cache: cannot lock it: {e}");
                    return fetch(0).await.map_err(|failure| failure.error);
                }
            }
        };

        // Whoever held the lock before us may have finished since we last looked.
        if let Some(token) = self.load(key, chrono::Utc::now()) {
            return Ok(token);
        }
        if let Some(message) = self.recent_failure(key, policy) {
            return Err(E::from(anyhow::anyhow!(message)));
        }

        let fetching_since = Instant::now();
        let mut attempt = 0u32;
        loop {
            let failure = match fetch(attempt).await {
                Ok(token) => {
                    let _ = std::fs::remove_file(self.failure_path(key));
                    if let Err(e) = self.store(key, &token) {
                        tracing::warn!("Could not cache the {}: {e:#}", key.kind);
                    }
                    return Ok(token);
                }
                Err(failure) => failure,
            };
            let delay = policy
                .retry_delays
                .get(attempt as usize)
                .copied()
                .map(jittered)
                .filter(|delay| {
                    failure.transient && fetching_since.elapsed() + *delay <= policy.retry_budget
                });
            let Some(delay) = delay else {
                self.record_failure(key, error_chain(&failure.error));
                return Err(failure.error);
            };
            tracing::warn!(
                "Fetching the {} failed, retrying in {:.1}s: {}",
                key.kind,
                delay.as_secs_f64(),
                error_chain(&failure.error)
            );
            tokio::time::sleep(delay).await;
            attempt += 1;
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::token_source::IdTokenError;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    const CHILD_DIR_ENV: &str = "DTOKENZ_TEST_CACHE_CHILD_DIR";

    fn key() -> CacheKey {
        CacheKey {
            kind: "id_token".to_string(),
            credential_audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/a".to_string(),
            credential_sha256: "abc".to_string(),
            service_account: Some("bridge@p.iam.gserviceaccount.com".to_string()),
            token_audience: "client-id".to_string(),
            scopes: vec!["openid".to_string()],
        }
    }

    fn cache(dir: &tempfile::TempDir) -> anyhow::Result<TokenCache> {
        TokenCache::new(dir.path().join("cache"))
            .ok_or_else(|| anyhow::anyhow!("cache should be enabled"))
    }

    fn fast_policy() -> FetchPolicy {
        FetchPolicy {
            retry_delays: vec![Duration::from_millis(5); 3],
            lock_poll_interval: Duration::from_millis(2),
            ..FetchPolicy::default()
        }
    }

    fn token(name: &str, valid_for: chrono::Duration) -> Token {
        Token {
            token: name.to_string(),
            expires_at: chrono::Utc::now() + valid_for,
        }
    }

    type Failure = FetchFailure<IdTokenError>;

    fn failure(message: &str, transient: bool) -> Failure {
        FetchFailure {
            error: IdTokenError::Anyhow(anyhow::anyhow!(message.to_string())),
            transient,
        }
    }

    /// Fetch through the cache with a closure that counts its calls and returns `name`.
    async fn fetch_counted(
        cache: &TokenCache,
        key: &CacheKey,
        calls: &AtomicU32,
        name: &str,
        valid_for: chrono::Duration,
    ) -> Result<Token, IdTokenError> {
        cache
            .get_or_fetch(key, &fast_policy(), |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, Failure>(token(name, valid_for))
            })
            .await
    }

    #[tokio::test]
    async fn cache_hit_avoids_a_second_fetch() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);

        let first = fetch_counted(&cache, &key(), &calls, "first", hour).await?;
        let second = fetch_counted(&cache, &key(), &calls, "second", hour).await?;

        assert_eq!(first.token, "first");
        assert_eq!(second.token, "first");
        assert_eq!(second.expires_at, first.expires_at);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn files_and_directory_are_private() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        fetch_counted(&cache, &key(), &calls, "t", chrono::Duration::hours(1)).await?;

        let mode = |path: &Path| -> anyhow::Result<u32> {
            Ok(std::fs::metadata(path)?.permissions().mode() & 0o777)
        };
        assert_eq!(mode(&cache.dir)?, 0o700);
        assert_eq!(mode(&cache.token_path(&key()))?, 0o600);
        assert_eq!(mode(&cache.lock_path(&key()))?, 0o600);
        // Nothing but the token and its lock: the temp file was renamed into place.
        assert_eq!(std::fs::read_dir(&cache.dir)?.count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn tokens_inside_the_expiry_slack_are_not_served_or_stored() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let nearly_expired = VALID_TOKEN_SLACK - chrono::Duration::seconds(5);

        // Returned to the caller that fetched it, but not written.
        let first = fetch_counted(&cache, &key(), &calls, "first", nearly_expired).await?;
        assert_eq!(first.token, "first");
        assert!(!cache.token_path(&key()).exists());

        // A stored token that has since come within the slack is not served.
        cache.write_atomically(
            &cache.token_path(&key()),
            &CacheEntry {
                version: ENTRY_VERSION,
                key: key(),
                token: "stale".to_string(),
                expires_at: chrono::Utc::now() + nearly_expired,
            },
        )?;
        let hour = chrono::Duration::hours(1);
        let second = fetch_counted(&cache, &key(), &calls, "second", hour).await?;
        assert_eq!(second.token, "second");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Just outside the slack is served.
        let almost = VALID_TOKEN_SLACK + chrono::Duration::seconds(30);
        let other = CacheKey {
            token_audience: "other".to_string(),
            ..key()
        };
        fetch_counted(&cache, &other, &calls, "third", almost).await?;
        let fourth = fetch_counted(&cache, &other, &calls, "fourth", hour).await?;
        assert_eq!(fourth.token, "third");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[tokio::test]
    async fn different_keys_do_not_share_entries() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);
        let keys = [
            key(),
            CacheKey {
                kind: "access_token".to_string(),
                ..key()
            },
            CacheKey {
                credential_audience: "//iam.googleapis.com/other".to_string(),
                ..key()
            },
            CacheKey {
                credential_sha256: "def".to_string(),
                ..key()
            },
            CacheKey {
                service_account: Some("other@p.iam.gserviceaccount.com".to_string()),
                ..key()
            },
            CacheKey {
                service_account: None,
                ..key()
            },
            CacheKey {
                token_audience: "other-client".to_string(),
                ..key()
            },
            CacheKey {
                scopes: vec!["openid".to_string(), "email".to_string()],
                ..key()
            },
            CacheKey {
                scopes: vec!["openidemail".to_string()],
                ..key()
            },
        ];
        for (i, key) in keys.iter().enumerate() {
            let name = format!("token-{i}");
            let fetched = fetch_counted(&cache, key, &calls, &name, hour).await?;
            assert_eq!(fetched.token, name);
        }
        assert_eq!(calls.load(Ordering::SeqCst), keys.len() as u32);
        for (i, key) in keys.iter().enumerate() {
            let cached = fetch_counted(&cache, key, &calls, "unused", hour).await?;
            assert_eq!(cached.token, format!("token-{i}"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), keys.len() as u32);
        Ok(())
    }

    #[tokio::test]
    async fn an_entry_for_another_key_in_the_same_file_is_a_miss() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);
        fetch_counted(&cache, &key(), &calls, "first", hour).await?;

        let other = CacheKey {
            service_account: Some("other@p.iam.gserviceaccount.com".to_string()),
            ..key()
        };
        std::fs::copy(cache.token_path(&key()), cache.token_path(&other))?;
        let fetched = fetch_counted(&cache, &other, &calls, "second", hour).await?;
        assert_eq!(fetched.token, "second");
        Ok(())
    }

    #[tokio::test]
    async fn corrupt_or_truncated_file_is_a_miss() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);
        fetch_counted(&cache, &key(), &calls, "first", hour).await?;
        let path = cache.token_path(&key());
        let valid = std::fs::read(&path)?;

        for contents in [&b"not json"[..], &b""[..], &valid[..valid.len() / 2]] {
            std::fs::write(&path, contents)?;
            let fetched = fetch_counted(&cache, &key(), &calls, "again", hour).await?;
            assert_eq!(fetched.token, "again");
        }
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // The last fetch replaced the corrupt file.
        let cached = fetch_counted(&cache, &key(), &calls, "unused", hour).await?;
        assert_eq!(cached.token, "again");
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        Ok(())
    }

    #[tokio::test]
    async fn directory_open_to_others_is_not_used() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        std::fs::create_dir(&cache.dir)?;
        std::fs::set_permissions(&cache.dir, std::fs::Permissions::from_mode(0o750))?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);

        fetch_counted(&cache, &key(), &calls, "first", hour).await?;
        let second = fetch_counted(&cache, &key(), &calls, "second", hour).await?;

        assert_eq!(second.token, "second");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(std::fs::read_dir(&cache.dir)?.count(), 0);
        Ok(())
    }

    #[test]
    fn cache_is_off_unless_an_absolute_directory_is_named() {
        assert!(TokenCache::from_env_value(None).is_none());
        assert!(TokenCache::from_env_value(Some("".into())).is_none());
        assert!(TokenCache::from_env_value(Some("relative/cache".into())).is_none());
        assert!(TokenCache::from_env_value(Some("/tmp/job/cache".into())).is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_fetch_once() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = Arc::new(AtomicU32::new(0));

        let tasks: Vec<_> = (0..16)
            .map(|i| {
                let cache = cache.clone();
                let calls = calls.clone();
                tokio::spawn(async move {
                    cache
                        .get_or_fetch(&key(), &fast_policy(), |_| async {
                            calls.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            Ok::<_, Failure>(token(
                                &format!("from-{i}"),
                                chrono::Duration::hours(1),
                            ))
                        })
                        .await
                })
            })
            .collect();
        let mut tokens = Vec::new();
        for task in tasks {
            tokens.push(task.await??.token);
        }

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokens.dedup();
        assert_eq!(tokens.len(), 1, "{tokens:?}");
        Ok(())
    }

    /// Not a test of its own: [`concurrent_processes_fetch_once`] runs this test binary with
    /// `CHILD_DIR_ENV` set, once per process.
    #[tokio::test]
    async fn concurrent_processes_child() -> anyhow::Result<()> {
        let Some(dir) = std::env::var_os(CHILD_DIR_ENV) else {
            return Ok(());
        };
        let dir = PathBuf::from(dir);
        let cache = TokenCache::new(dir.join("cache"))
            .ok_or_else(|| anyhow::anyhow!("cache should be enabled"))?;
        let fetched: Token = cache
            .get_or_fetch(&key(), &FetchPolicy::default(), |_| async {
                use std::io::Write;
                let mut log = std::fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(dir.join("fetches"))
                    .map_err(|e| FetchFailure::permanent(IdTokenError::Anyhow(e.into())))?;
                writeln!(log, "{}", std::process::id())
                    .map_err(|e| FetchFailure::permanent(IdTokenError::Anyhow(e.into())))?;
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok::<_, Failure>(token(
                    &format!("from-{}", std::process::id()),
                    chrono::Duration::hours(1),
                ))
            })
            .await?;
        std::fs::write(
            dir.join(format!("result-{}", std::process::id())),
            fetched.token,
        )?;
        Ok(())
    }

    #[test]
    fn concurrent_processes_fetch_once() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let children: Vec<_> = (0..8)
            .map(|_| {
                std::process::Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "token_cache::tests::concurrent_processes_child",
                        "--test-threads=1",
                    ])
                    .env(CHILD_DIR_ENV, dir.path())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
            })
            .collect::<Result<_, std::io::Error>>()?;
        for mut child in children {
            assert!(child.wait()?.success());
        }

        let fetches = std::fs::read_to_string(dir.path().join("fetches"))?;
        assert_eq!(fetches.lines().count(), 1, "fetching processes: {fetches}");
        let mut results = Vec::new();
        for entry in std::fs::read_dir(dir.path())? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with("result-") {
                results.push(std::fs::read_to_string(entry.path())?);
            }
        }
        assert_eq!(results.len(), 8);
        let expected = format!("from-{}", fetches.trim());
        assert!(results.iter().all(|r| *r == expected), "{results:?}");
        Ok(())
    }

    #[tokio::test]
    async fn transient_failures_are_retried_until_success() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let mut attempts = Vec::new();

        let fetched: Token = cache
            .get_or_fetch(&key(), &fast_policy(), |attempt| {
                attempts.push(attempt);
                async move {
                    if attempt < 2 {
                        Err(failure("quota_exceeded", true))
                    } else {
                        Ok(token("after-retries", chrono::Duration::hours(1)))
                    }
                }
            })
            .await?;

        assert_eq!(fetched.token, "after-retries");
        assert_eq!(attempts, vec![0, 1, 2]);
        assert!(!cache.failure_path(&key()).exists());
        Ok(())
    }

    #[tokio::test]
    async fn permanent_failures_are_not_retried() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);

        let result: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &fast_policy(), |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(failure("permission denied", false))
            })
            .await;

        let Err(error) = result else {
            anyhow::bail!("expected an error");
        };
        assert_eq!(error.to_string(), "permission denied");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn retries_stop_at_the_budget() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let policy = FetchPolicy {
            retry_delays: vec![Duration::from_millis(20); 3],
            retry_budget: Duration::from_millis(30),
            ..fast_policy()
        };

        let result: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(failure("quota_exceeded", true))
            })
            .await;

        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn persistent_failure_fails_fast_for_waiters() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = Arc::new(AtomicU32::new(0));
        let policy = FetchPolicy {
            retry_delays: vec![Duration::from_millis(50); 3],
            ..fast_policy()
        };

        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let cache = cache.clone();
                let calls = calls.clone();
                let policy = policy.clone();
                tokio::spawn(async move {
                    let result: Result<Token, IdTokenError> = cache
                        .get_or_fetch(&key(), &policy, |_| async {
                            calls.fetch_add(1, Ordering::SeqCst);
                            Err(failure("quota_exceeded: throttled", true))
                        })
                        .await;
                    result
                })
            })
            .collect();
        let mut errors = Vec::new();
        for task in tasks {
            match task.await? {
                Ok(_) => anyhow::bail!("expected an error"),
                Err(e) => errors.push(e.to_string()),
            }
        }

        // One caller made its first attempt and three retries; the other seven made none.
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(errors.iter().filter(|e| e.contains("another")).count(), 7);
        assert!(errors.iter().all(|e| e.contains("quota_exceeded")));

        // A caller arriving shortly afterwards does not fetch either.
        let late: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(failure("quota_exceeded: throttled", true))
            })
            .await;
        assert!(late.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        Ok(())
    }

    #[tokio::test]
    async fn fetching_resumes_once_the_failure_is_old() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let policy = FetchPolicy {
            failure_ttl: Duration::from_millis(50),
            ..fast_policy()
        };

        let failed: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(failure("permission denied", false))
            })
            .await;
        assert!(failed.is_err());
        tokio::time::sleep(Duration::from_millis(80)).await;

        let fetched: Token = cache
            .get_or_fetch(&key(), &policy, |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, Failure>(token("recovered", chrono::Duration::hours(1)))
            })
            .await?;
        assert_eq!(fetched.token, "recovered");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(!cache.failure_path(&key()).exists());
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waiting_for_the_lock_times_out() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let policy = FetchPolicy {
            lock_timeout: Duration::from_millis(50),
            ..fast_policy()
        };

        let holder = {
            let cache = cache.clone();
            let policy = policy.clone();
            tokio::spawn(async move {
                let result: Result<Token, IdTokenError> = cache
                    .get_or_fetch(&key(), &policy, |_| async {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        Ok::<_, Failure>(token("slow", chrono::Duration::hours(1)))
                    })
                    .await;
                result
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let calls = AtomicU32::new(0);
        let waiter: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, Failure>(token("waiter", chrono::Duration::hours(1)))
            })
            .await;

        let Err(error) = waiter else {
            anyhow::bail!("expected a timeout");
        };
        assert!(error.to_string().contains("timed out"), "{error}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(holder.await??.token, "slow");
        Ok(())
    }
}
