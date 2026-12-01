//! Opt-in on-disk token cache for the external account (Workload Identity Federation) path.
//!
//! Short-lived processes such as a Bazel credential helper each start with an empty in-memory
//! cache, so without this every invocation performs its own token exchange. The cache lets the
//! invocations of one job share a token, and a file lock makes processes that start together
//! perform a single exchange between them.
//!
//! Nothing here runs unless [`CACHE_DIR_ENV`] names a directory.
//!
//! # The directory must belong to one identity
//!
//! The directory must be private to one job or identity and deleted with it. That is the rule;
//! the cache key does not replace it.
//!
//! A cached token is keyed on the credential file (its contents, canonical path, inode and
//! modification time), not on the subject that file federates as: learning the subject means
//! running the credential's executable, which is the very work a cache hit is meant to avoid.
//! Whoever can read the directory and presents the same credential file gets the cached token,
//! and is held back by the same recorded failure. A credential file that jobs with different
//! identities all read without rewriting it, or a copy that keeps the path, inode and
//! modification time, has the same key. The cache refuses a directory that is a symbolic link,
//! is not owned by the current user, or is accessible by anyone else, but it cannot tell two
//! jobs of the same user apart.

use crate::state::VALID_TOKEN_SLACK;
use crate::token_source::Token;
use anyhow::Context;
use rand::Rng;
use sha2::Digest;
use std::fs::TryLockError;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Directory to cache external account ID tokens in. Unset or empty means no cache.
///
/// The directory must be private to one job or identity and deleted with it: tokens are written
/// there in plain text, and are served to any process that presents the same credential file.
/// It is created with mode 0700 if missing. It is not used if it is a symbolic link, is owned by
/// another user, or is accessible by other users.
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
    /// Which file the credential document came from: its canonical path, inode and
    /// modification time. A job that writes its own credential file gets its own entries; jobs
    /// that read one unchanged file do not.
    pub credential_file: String,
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
        field(&mut hasher, &self.credential_file);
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

/// Timing of retries and of waiting on other processes.
#[derive(Clone, Debug)]
pub(crate) struct FetchPolicy {
    /// Wait before each retry of a transient failure; one retry per entry.
    pub retry_delays: Vec<Duration>,
    /// The longest one call may take in all: waiting for another process, fetching, and
    /// retrying. The default leaves room under the 30 seconds Bazel allows a credential helper.
    pub deadline: Duration,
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
            deadline: Duration::from_secs(20),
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

/// File access that trusts nothing another user could have put in place.
#[cfg(unix)]
mod private_fs {
    use anyhow::Context;
    use std::fs::{File, Metadata, OpenOptions};
    use std::io::Read;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    fn current_uid() -> u32 {
        // SAFETY: geteuid has no preconditions and always succeeds.
        unsafe { libc::geteuid() }
    }

    fn check_private(metadata: &Metadata, path: &Path) -> anyhow::Result<()> {
        if metadata.uid() != current_uid() {
            anyhow::bail!(
                "{} is owned by uid {}, not by the current user (uid {})",
                path.display(),
                metadata.uid(),
                current_uid()
            );
        }
        let mode = metadata.mode() & 0o777;
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "{} is accessible by other users (mode {:03o})",
                path.display(),
                mode
            );
        }
        Ok(())
    }

    fn check_private_file(file: &File, path: &Path) -> anyhow::Result<()> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            anyhow::bail!("{} is not a regular file", path.display());
        }
        check_private(&metadata, path)
    }

    /// Create `dir` with mode 0700 if it is missing, and check that it is a real directory
    /// that only the current user can access.
    pub(super) fn ensure_private_dir(dir: &Path) -> anyhow::Result<()> {
        let metadata = match std::fs::symlink_metadata(dir) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .with_context(|| format!("creating {}", dir.display()))?;
                std::fs::symlink_metadata(dir)
                    .with_context(|| format!("inspecting {}", dir.display()))?
            }
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", dir.display())),
        };
        if metadata.file_type().is_symlink() {
            anyhow::bail!("{} is a symbolic link", dir.display());
        }
        if !metadata.is_dir() {
            anyhow::bail!("{} is not a directory", dir.display());
        }
        check_private(&metadata, dir)
    }

    pub(super) fn open_lock_file(path: &Path) -> anyhow::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("opening {}", path.display()))?;
        check_private_file(&file, path)?;
        Ok(file)
    }

    /// The contents of `path`, or `None` if there is no such file. Fails unless it is a regular
    /// file, not a link, that only the current user can access.
    pub(super) fn read_private_file(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
        let mut file = match OpenOptions::new()
            .read(true)
            // Without O_NONBLOCK, opening a FIFO someone planted would hang.
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("opening {}", path.display())),
        };
        check_private_file(&file, path)?;
        let mut contents = Vec::new();
        file.read_to_end(&mut contents)?;
        Ok(Some(contents))
    }
}

/// [`TokenCache::new`] never returns a cache on these platforms, so none of this is reached.
#[cfg(not(unix))]
mod private_fs {
    use std::fs::File;
    use std::path::Path;

    pub(super) fn ensure_private_dir(_dir: &Path) -> anyhow::Result<()> {
        anyhow::bail!("the token cache is only supported on unix")
    }

    pub(super) fn open_lock_file(_path: &Path) -> anyhow::Result<File> {
        anyhow::bail!("the token cache is only supported on unix")
    }

    pub(super) fn read_private_file(_path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
        anyhow::bail!("the token cache is only supported on unix")
    }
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
            tracing::warn!(
                "dtokenz token cache DISABLED: {CACHE_DIR_ENV} is only supported on unix"
            );
            return None;
        }
        if !dir.is_absolute() {
            tracing::warn!(
                "dtokenz token cache DISABLED: {CACHE_DIR_ENV}={} is not an absolute path",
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

    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        match private_fs::read_private_file(path) {
            Ok(contents) => contents,
            Err(e) => {
                tracing::warn!("Ignoring {}: {e:#}", path.display());
                None
            }
        }
    }

    /// The cached token for exactly this key, unless it is missing, unreadable, or expires
    /// within the usual slack.
    fn load(&self, key: &CacheKey, now: chrono::DateTime<chrono::Utc>) -> Option<Token> {
        let path = self.token_path(key);
        let contents = self.read(&path)?;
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
        // tempfile creates the file with mode 0600, and removes it again if we fail below.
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
        let contents = self.read(&self.failure_path(key))?;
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

    fn out_of_time<E: From<anyhow::Error>>(key: &CacheKey, policy: &FetchPolicy, doing: &str) -> E {
        E::from(anyhow::anyhow!(
            "timed out {doing} the {}: no result within the {}s allowed for one call",
            key.kind,
            policy.deadline.as_secs()
        ))
    }

    /// Fetch once, as if there were no cache, but still within the deadline of the call.
    async fn fetch_without_cache<E, Fut>(
        key: &CacheKey,
        policy: &FetchPolicy,
        deadline: Instant,
        attempt: Fut,
    ) -> Result<Token, E>
    where
        E: From<anyhow::Error>,
        Fut: Future<Output = Result<Token, FetchFailure<E>>>,
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(remaining, attempt).await {
            Ok(result) => result.map_err(|failure| failure.error),
            Err(_) => Err(Self::out_of_time(key, policy, "fetching")),
        }
    }

    /// Say, in one line that is hard to miss, that this process is not caching. Without the
    /// cache every process exchanges its own tokens, which is what exhausts the quota.
    fn warn_disabled(&self, reason: &anyhow::Error) {
        tracing::warn!(
            "dtokenz token cache DISABLED: {CACHE_DIR_ENV}={} cannot be used: {reason:#}. This \
             process exchanges its own tokens",
            self.dir.display()
        );
    }

    /// Return the cached token for `key`, or run `fetch` and cache what it returns.
    ///
    /// Callers in any number of processes are serialized by a file lock, so one of them fetches
    /// and the others read its result. `fetch` is given the attempt number, starting at 0, and
    /// is called again after a delay while its failures are transient and `policy` allows. Once
    /// it has failed for good, callers fail without fetching for `policy.failure_ttl`.
    ///
    /// The whole call, from waiting for the lock to the last retry, ends within
    /// `policy.deadline`: an attempt still running then is abandoned. That includes whatever
    /// `fetch` does before it reaches the network, such as running a credential's executable.
    ///
    /// A caller whose own fetch failed or ran out of time records the failure. One that only ran
    /// out of time waiting for another process does not: that process may yet succeed.
    ///
    /// If the cache directory is unusable, `fetch` runs once as if there were no cache, within
    /// the same deadline.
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
        let deadline = Instant::now() + policy.deadline;
        let lock_file = match private_fs::ensure_private_dir(&self.dir)
            .and_then(|()| private_fs::open_lock_file(&self.lock_path(key)))
        {
            Ok(file) => file,
            Err(e) => {
                self.warn_disabled(&e);
                return Self::fetch_without_cache(key, policy, deadline, fetch(0)).await;
            }
        };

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
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(Self::out_of_time(
                            key,
                            policy,
                            "waiting for another dtokenz process to fetch",
                        ));
                    }
                    tokio::time::sleep(jittered(policy.lock_poll_interval).min(remaining)).await;
                }
                Err(TryLockError::Error(e)) => {
                    self.warn_disabled(&anyhow::anyhow!(e).context("locking the cache"));
                    return Self::fetch_without_cache(key, policy, deadline, fetch(0)).await;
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

        let mut attempt = 0u32;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let failure = match tokio::time::timeout(remaining, fetch(attempt)).await {
                Err(_) => {
                    let error: E = Self::out_of_time(key, policy, "fetching");
                    self.record_failure(key, error.to_string());
                    return Err(error);
                }
                Ok(Ok(token)) => {
                    let _ = std::fs::remove_file(self.failure_path(key));
                    if let Err(e) = self.store(key, &token) {
                        tracing::warn!("Could not cache the {}: {e:#}", key.kind);
                    }
                    return Ok(token);
                }
                Ok(Err(failure)) => failure,
            };
            let delay = policy
                .retry_delays
                .get(attempt as usize)
                .copied()
                .map(jittered)
                .filter(|delay| failure.transient && Instant::now() + *delay < deadline);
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
    const CHILD_HANGS_ENV: &str = "DTOKENZ_TEST_CACHE_CHILD_HANGS";

    fn key() -> CacheKey {
        CacheKey {
            kind: "id_token".to_string(),
            credential_audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/a".to_string(),
            credential_sha256: "abc".to_string(),
            credential_file: "/job/1/credentials.json:1:2".to_string(),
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
                credential_file: "/job/2/credentials.json:1:2".to_string(),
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

    #[tokio::test]
    async fn symlinked_directory_is_not_used() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let target = dir.path().join("elsewhere");
        std::fs::create_dir(&target)?;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))?;
        std::os::unix::fs::symlink(&target, &cache.dir)?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);

        fetch_counted(&cache, &key(), &calls, "first", hour).await?;
        let second = fetch_counted(&cache, &key(), &calls, "second", hour).await?;

        assert_eq!(second.token, "second");
        assert_eq!(std::fs::read_dir(&target)?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn cache_files_that_are_links_or_open_to_others_are_not_trusted() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);
        fetch_counted(&cache, &key(), &calls, "first", hour).await?;
        let path = cache.token_path(&key());

        // Readable by others: whoever made it so may have written it too.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        let fetched = fetch_counted(&cache, &key(), &calls, "second", hour).await?;
        assert_eq!(fetched.token, "second");

        // A link to a perfectly valid entry kept somewhere else.
        let elsewhere = dir.path().join("elsewhere.json");
        std::fs::rename(&path, &elsewhere)?;
        std::os::unix::fs::symlink(&elsewhere, &path)?;
        let fetched = fetch_counted(&cache, &key(), &calls, "third", hour).await?;
        assert_eq!(fetched.token, "third");
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // Storing replaced the link with a real file; it did not write through it.
        assert!(std::fs::symlink_metadata(&path)?.is_file());
        assert!(std::fs::read_to_string(&elsewhere)?.contains("second"));
        Ok(())
    }

    #[tokio::test]
    async fn lock_file_that_is_a_link_disables_the_cache() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        std::fs::DirBuilder::new().create(&cache.dir)?;
        std::fs::set_permissions(&cache.dir, std::fs::Permissions::from_mode(0o700))?;
        let elsewhere = dir.path().join("elsewhere.lock");
        std::fs::write(&elsewhere, "")?;
        std::os::unix::fs::symlink(&elsewhere, cache.lock_path(&key()))?;
        let calls = AtomicU32::new(0);
        let hour = chrono::Duration::hours(1);

        fetch_counted(&cache, &key(), &calls, "first", hour).await?;
        let second = fetch_counted(&cache, &key(), &calls, "second", hour).await?;

        assert_eq!(second.token, "second");
        assert!(!cache.token_path(&key()).exists());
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
                if std::env::var_os(CHILD_HANGS_ENV).is_some() {
                    std::future::pending::<()>().await;
                }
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

    /// The real thing behind [`successor_of_a_dead_holder_keeps_its_original_deadline`]: the
    /// kernel releases the lock of a process that is killed while fetching.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn waiter_takes_over_from_a_killed_process() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut holder = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "token_cache::tests::concurrent_processes_child",
                "--test-threads=1",
            ])
            .env(CHILD_DIR_ENV, dir.path())
            .env(CHILD_HANGS_ENV, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        // The child writes this once it holds the lock and is "fetching".
        let fetches = dir.path().join("fetches");
        let waiting_since = Instant::now();
        while !fetches.exists() {
            if waiting_since.elapsed() > Duration::from_secs(60) {
                let _ = holder.kill();
                anyhow::bail!("the child never started fetching");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let cache = TokenCache::new(dir.path().join("cache"))
            .ok_or_else(|| anyhow::anyhow!("cache should be enabled"))?;
        let policy = FetchPolicy {
            deadline: Duration::from_secs(60),
            ..fast_policy()
        };
        let calls = Arc::new(AtomicU32::new(0));
        let waiter = {
            let cache = cache.clone();
            let calls = calls.clone();
            tokio::spawn(async move {
                let result: Result<Token, IdTokenError> = cache
                    .get_or_fetch(&key(), &policy, |_| async {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, Failure>(token("successor", chrono::Duration::hours(1)))
                    })
                    .await;
                result
            })
        };
        // The waiter cannot get anywhere while the child lives.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!waiter.is_finished());

        holder.kill()?;
        holder.wait()?;

        assert_eq!(waiter.await??.token, "successor");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(!cache.failure_path(&key()).exists());
        Ok(())
    }

    #[tokio::test]
    async fn hung_attempt_without_a_usable_directory_is_abandoned_too() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        std::fs::create_dir(&cache.dir)?;
        std::fs::set_permissions(&cache.dir, std::fs::Permissions::from_mode(0o750))?;
        let policy = FetchPolicy {
            deadline: Duration::from_millis(200),
            ..fast_policy()
        };

        let started = Instant::now();
        let hung: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| {
                std::future::pending::<Result<Token, Failure>>()
            })
            .await;

        let Err(error) = hung else {
            anyhow::bail!("expected a timeout");
        };
        assert!(error.to_string().contains("timed out fetching"), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(std::fs::read_dir(&cache.dir)?.count(), 0);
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
    async fn no_retry_starts_that_would_pass_the_deadline() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let calls = AtomicU32::new(0);
        // The first retry fits easily; the second would end long after the deadline.
        let policy = FetchPolicy {
            retry_delays: vec![Duration::from_millis(1), Duration::from_secs(600)],
            deadline: Duration::from_secs(60),
            ..fast_policy()
        };

        let started = Instant::now();
        let result: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(failure("quota_exceeded", true))
            })
            .await;

        let Err(error) = result else {
            anyhow::bail!("expected an error");
        };
        assert_eq!(error.to_string(), "quota_exceeded");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(started.elapsed() < Duration::from_secs(30));
        Ok(())
    }

    #[tokio::test]
    async fn hung_attempt_is_abandoned_at_the_deadline() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = cache(&dir)?;
        let policy = FetchPolicy {
            deadline: Duration::from_millis(200),
            ..fast_policy()
        };

        let started = Instant::now();
        let hung: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| {
                std::future::pending::<Result<Token, Failure>>()
            })
            .await;

        let Err(error) = hung else {
            anyhow::bail!("expected a timeout");
        };
        assert!(error.to_string().contains("timed out fetching"), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(200));
        assert!(started.elapsed() < Duration::from_secs(10));

        // The next caller is told about it instead of hanging in turn.
        let calls = AtomicU32::new(0);
        let next: Result<Token, IdTokenError> = cache
            .get_or_fetch(&key(), &policy, |_| async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok::<_, Failure>(token("unused", chrono::Duration::hours(1)))
            })
            .await;
        let Err(error) = next else {
            anyhow::bail!("expected the recorded failure");
        };
        assert!(error.to_string().contains("timed out fetching"), "{error}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        Ok(())
    }

    /// A holder that is killed leaves no token and no failure marker. Whoever takes over has
    /// only what is left of its own deadline, not a fresh one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn successor_of_a_dead_holder_keeps_its_original_deadline() -> anyhow::Result<()> {
        for successor_hangs in [false, true] {
            let dir = tempfile::tempdir()?;
            let cache = cache(&dir)?;
            let policy = FetchPolicy {
                deadline: Duration::from_millis(1500),
                ..fast_policy()
            };

            let holder = {
                let cache = cache.clone();
                let policy = FetchPolicy {
                    deadline: Duration::from_secs(600),
                    ..fast_policy()
                };
                tokio::spawn(async move {
                    let result: Result<Token, IdTokenError> = cache
                        .get_or_fetch(&key(), &policy, |_| {
                            std::future::pending::<Result<Token, Failure>>()
                        })
                        .await;
                    result
                })
            };
            tokio::time::sleep(Duration::from_millis(100)).await;

            let started = Instant::now();
            let waiters: Vec<_> = (0..4)
                .map(|_| {
                    let cache = cache.clone();
                    let policy = policy.clone();
                    tokio::spawn(async move {
                        let result: Result<Token, IdTokenError> = cache
                            .get_or_fetch(&key(), &policy, |_| async move {
                                if successor_hangs {
                                    std::future::pending::<()>().await;
                                }
                                Ok::<_, Failure>(token("successor", chrono::Duration::hours(1)))
                            })
                            .await;
                        result
                    })
                })
                .collect();
            // Dropping the holder releases its lock, as the kernel does for a dead process.
            tokio::time::sleep(Duration::from_millis(500)).await;
            holder.abort();
            let _ = holder.await;

            for waiter in waiters {
                match waiter.await? {
                    Ok(fetched) if !successor_hangs => assert_eq!(fetched.token, "successor"),
                    Err(e) if successor_hangs => {
                        assert!(e.to_string().contains("timed out"), "{e}")
                    }
                    other => anyhow::bail!("unexpected result: {other:?}"),
                }
            }
            // Every waiter is done by its own deadline, plus slack for a loaded machine: the
            // time spent waiting for the dead holder was not handed back.
            assert!(started.elapsed() < Duration::from_millis(1500 + 1000));
            if successor_hangs {
                assert!(started.elapsed() >= Duration::from_millis(1400));
            }
        }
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
            deadline: Duration::from_millis(50),
            ..fast_policy()
        };

        let release = Arc::new(tokio::sync::Notify::new());
        let holder = {
            let cache = cache.clone();
            let release = release.clone();
            let policy = FetchPolicy {
                deadline: Duration::from_secs(60),
                ..fast_policy()
            };
            tokio::spawn(async move {
                let result: Result<Token, IdTokenError> = cache
                    .get_or_fetch(&key(), &policy, |_| async {
                        release.notified().await;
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
        // Giving up on the wait says nothing about the fetch still under way, so the callers
        // behind are not told that it failed.
        assert!(!cache.failure_path(&key()).exists());
        release.notify_one();
        assert_eq!(holder.await??.token, "slow");
        Ok(())
    }
}
