use crate::application_default_credentials::{
    ApplicationDefaultCredentials, ExternalAccountDetails,
};
use crate::oauth_config::OAuthConfig;
use crate::token_cache::{CacheKey, FetchFailure, FetchPolicy, TokenCache};
use crate::token_source::{
    AccessTokenError, IdTokenError, Token, TokenSource, fetch_raw_token_from_google_sdk,
};
use axum::http::{Extensions, HeaderMap};
use google_cloud_auth::credentials::{CacheableResource, Credentials, CredentialsProvider};
use google_cloud_auth::errors::CredentialsError;
use itertools::Itertools;
use sha2::Digest;
use std::fmt::{Debug, Formatter};
use std::sync::Arc;
use tokio::sync::RwLock;

/// Service account to mint ID tokens as when the credential file has no
/// `service_account_impersonation_url`. The federated principal needs
/// `roles/iam.serviceAccountOpenIdTokenCreator` on it.
pub const ID_TOKEN_SERVICE_ACCOUNT_ENV: &str = "DTOKENZ_ID_TOKEN_SERVICE_ACCOUNT";

pub use crate::token_cache::CACHE_DIR_ENV;

const IAM_CREDENTIALS_URL: &str = "https://iamcredentials.googleapis.com";
const CLOUD_PLATFORM_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";

/// Assumed validity when tokeninfo will not describe a federated access token.
const FALLBACK_ACCESS_TOKEN_VALIDITY: chrono::Duration = chrono::Duration::minutes(30);

pub struct ExternalAccountInner {
    /// Access-token credentials; impersonating if the file names a service account.
    ///
    /// Building credentials starts a token exchange in the background, so with a token cache
    /// these are only built once a token is actually needed.
    credentials: Option<Credentials>,
    /// The federated principal, used to call `generateIdToken`.
    federated_credentials: Option<Credentials>,
    scopes: Vec<String>,
}

/// Stands in for credentials that could not be built, where an error cannot be returned.
#[derive(Debug)]
struct InvalidCredentials(String);

impl CredentialsProvider for InvalidCredentials {
    async fn headers(
        &self,
        _extensions: Extensions,
    ) -> Result<CacheableResource<HeaderMap>, CredentialsError> {
        Err(CredentialsError::from_msg(false, self.0.clone()))
    }

    async fn universe_domain(&self) -> Option<String> {
        None
    }
}

/// Token source for an `external_account` credential file (Workload Identity Federation).
///
/// Access tokens come from the Security Token Service via the Google SDK. Google does not issue
/// ID tokens for federated principals, so those are minted with `generateIdToken` on the service
/// account in `service_account_impersonation_url`, or the one named by
/// [`ID_TOKEN_SERVICE_ACCOUNT_ENV`] when the file has none.
///
/// # Caching ID tokens between processes
///
/// By default nothing is written to disk and every process exchanges its own tokens. If
/// [`CACHE_DIR_ENV`] names a directory, ID tokens are cached there, so that many short-lived
/// processes (a Bazel credential helper, say) share one token exchange:
///
/// - Only one process at a time fetches; the others wait for it and use its token.
/// - A throttled or otherwise transient failure is retried a few times. After a failure, other
///   processes fail without trying for 15 seconds.
/// - One call takes 20 seconds at most, counting the wait for another process, the fetch and
///   its retries. A request still unanswered then is abandoned. Running the credential's
///   executable to get the subject token counts towards that time.
/// - Credentials are built on first use rather than in [`ExternalAccount::new`], so an invalid
///   credential file is reported by the first token request instead.
///
/// **The directory must be private to one job or identity, and deleted with it.** Tokens are
/// stored in plain text, in files with mode 0600. A token is reused for the same credential file
/// (contents, canonical path, inode and modification time), service account, OAuth client id
/// and scopes. It is not tied to the subject the credential file federates as, because finding
/// that out means running the credential's executable in every process. Workloads that share
/// the directory and read the same credential file therefore share tokens, and a failure
/// recorded by one holds the others back for 15 seconds.
///
/// The directory is created with mode 0700 if missing. It is not used if it is a symbolic link,
/// is owned by another user, or is accessible by other users; a warning that starts
/// `dtokenz token cache DISABLED` says so, and the process fetches its own tokens. Access tokens
/// are never cached on disk.
pub struct ExternalAccount {
    oauth_config: OAuthConfig,
    adc: ExternalAccountDetails,
    id_token_service_account: Option<String>,
    cache: Option<TokenCache>,
    /// Which file `adc` was read from; part of the cache key.
    credential_file: String,
    fetch_policy: FetchPolicy,
    iam_credentials_url: String,
    /// Tests mint their own ID tokens, which Google's keys cannot verify.
    #[cfg(test)]
    verify_id_tokens: bool,
    inner: Arc<RwLock<ExternalAccountInner>>,
}

/// The canonical path, inode and modification time of the credential file. A job that writes
/// its own credential file gets its own cache entries, even for an identical document.
fn credential_file_identity(path: &std::path::Path, modified: std::time::SystemTime) -> String {
    // The same file, however it was named: a relative path depends on the working directory.
    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let modified = modified
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since_epoch| since_epoch.as_nanos())
        .unwrap_or_default();
    #[cfg(unix)]
    let inode = std::fs::metadata(path)
        .map(|metadata| std::os::unix::fs::MetadataExt::ino(&metadata))
        .unwrap_or_default();
    #[cfg(not(unix))]
    let inode = 0u64;
    format!("{}:{inode}:{modified}", path.display())
}

impl ExternalAccount {
    /// Returns `Ok(None)` unless the application default credentials file is an `external_account`.
    pub async fn new(
        oauth_config: &OAuthConfig,
        scopes: &[impl AsRef<str>],
    ) -> anyhow::Result<Option<Self>> {
        let (adc, modified) = match ApplicationDefaultCredentials::load_from_file(None)? {
            Some((ApplicationDefaultCredentials::ExternalAccount(adc), modified)) => {
                (adc, modified)
            }
            _ => return Ok(None),
        };
        let scopes: Vec<_> = scopes.iter().map(|s| s.as_ref().to_string()).collect();
        let id_token_service_account = adc.impersonated_service_account().or_else(|| {
            std::env::var(ID_TOKEN_SERVICE_ACCOUNT_ENV)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        });
        let cache = TokenCache::from_env();
        let credential_file = match &cache {
            Some(_) => credential_file_identity(&ApplicationDefaultCredentials::path()?, modified),
            None => String::new(),
        };
        Self::from_details(
            oauth_config,
            adc,
            scopes,
            id_token_service_account,
            cache,
            credential_file,
        )
        .map(Some)
    }

    fn from_details(
        oauth_config: &OAuthConfig,
        adc: ExternalAccountDetails,
        scopes: Vec<String>,
        id_token_service_account: Option<String>,
        cache: Option<TokenCache>,
        credential_file: String,
    ) -> anyhow::Result<Self> {
        let (credentials, federated_credentials) = if cache.is_some() {
            (None, None)
        } else {
            (
                Some(Self::build_credentials(&adc, &scopes)?),
                Some(Self::build_federated_credentials(&adc)?),
            )
        };
        Ok(Self {
            oauth_config: oauth_config.clone(),
            adc,
            id_token_service_account,
            cache,
            credential_file,
            fetch_policy: FetchPolicy::default(),
            iam_credentials_url: IAM_CREDENTIALS_URL.to_string(),
            #[cfg(test)]
            verify_id_tokens: true,
            inner: Arc::new(RwLock::new(ExternalAccountInner {
                credentials,
                federated_credentials,
                scopes,
            })),
        })
    }

    fn build_credentials(
        adc: &ExternalAccountDetails,
        scopes: &[String],
    ) -> anyhow::Result<Credentials> {
        Ok(
            google_cloud_auth::credentials::external_account::Builder::new(adc.to_json())
                .with_scopes(scopes.iter().cloned())
                .build()?,
        )
    }

    fn build_federated_credentials(adc: &ExternalAccountDetails) -> anyhow::Result<Credentials> {
        Ok(
            google_cloud_auth::credentials::external_account::Builder::new(
                adc.to_json_without_impersonation(),
            )
            .with_scopes([CLOUD_PLATFORM_SCOPE])
            .build()?,
        )
    }

    async fn access_credentials(&self) -> anyhow::Result<Credentials> {
        if let Some(credentials) = &self.inner.read().await.credentials {
            return Ok(credentials.clone());
        }
        let mut writer = self.inner.write().await;
        if let Some(credentials) = &writer.credentials {
            return Ok(credentials.clone());
        }
        let credentials = Self::build_credentials(&self.adc, &writer.scopes)?;
        writer.credentials = Some(credentials.clone());
        Ok(credentials)
    }

    async fn federated_credentials(&self) -> anyhow::Result<Credentials> {
        if let Some(credentials) = &self.inner.read().await.federated_credentials {
            return Ok(credentials.clone());
        }
        let mut writer = self.inner.write().await;
        if let Some(credentials) = &writer.federated_credentials {
            return Ok(credentials.clone());
        }
        let credentials = Self::build_federated_credentials(&self.adc)?;
        writer.federated_credentials = Some(credentials.clone());
        Ok(credentials)
    }

    /// A token for the federated principal, to call `generateIdToken` with.
    ///
    /// Credentials remember a failed exchange, so pass `rebuild` to try the exchange again.
    async fn fetch_bearer(&self, rebuild: bool) -> Result<String, FetchFailure<IdTokenError>> {
        if rebuild {
            self.inner.write().await.federated_credentials = None;
        }
        let federated = self
            .federated_credentials()
            .await
            .map_err(|e| FetchFailure::permanent(IdTokenError::Anyhow(e)))?;
        fetch_federated_token(federated)
            .await
            .map_err(|e| FetchFailure {
                transient: is_transient_exchange_error(&e),
                error: IdTokenError::Anyhow(
                    anyhow::anyhow!(e)
                        .context("fetching a federated access token for generateIdToken"),
                ),
            })
    }

    async fn mint_id_token(
        &self,
        service_account: &str,
        rebuild: bool,
    ) -> Result<Token, FetchFailure<IdTokenError>> {
        let bearer = self.fetch_bearer(rebuild).await?;
        let jwt = generate_id_token_attempt(
            &self.iam_credentials_url,
            service_account,
            &self.oauth_config.web.client_id,
            &bearer,
        )
        .await?;
        #[cfg(test)]
        if !self.verify_id_tokens {
            return Token::decode_self_signed_jwt(jwt)
                .map_err(|e| FetchFailure::permanent(IdTokenError::Anyhow(e)));
        }
        Token::from_id_token(jwt)
            .await
            .map_err(|e| FetchFailure::permanent(IdTokenError::Anyhow(e)))
    }

    /// Everything the ID token depends on that can be known without fetching anything: which
    /// credential file asked, for which service account, and for which audience. The subject the
    /// credential federates as is not part of it; see [`ExternalAccount`].
    fn id_token_cache_key(&self, service_account: &str, scopes: &[String]) -> CacheKey {
        CacheKey {
            kind: "id_token".to_string(),
            credential_audience: self.adc.audience.clone(),
            credential_sha256: hex::encode(sha2::Sha256::digest(
                self.adc.to_json().to_string().as_bytes(),
            )),
            credential_file: self.credential_file.clone(),
            service_account: Some(service_account.to_string()),
            token_audience: self.oauth_config.web.client_id.clone(),
            scopes: scopes.iter().cloned().sorted().collect(),
        }
    }

    /// The service account ID tokens are minted as, if one is configured.
    pub fn id_token_service_account(&self) -> Option<&str> {
        self.id_token_service_account.as_deref()
    }
}

impl Debug for ExternalAccount {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ExternalAccount(client_id={}, audience={}, id_token_service_account={:?}, inner=...)",
            self.oauth_config.web.client_id, self.adc.audience, self.id_token_service_account
        )
    }
}

/// Fetch an access token, reporting a failed STS exchange as such rather than as expired
/// credentials. Rebuilding the credentials would not change the outcome, so no retry here; see
/// [`is_transient_exchange_error`] for the failures worth trying again later.
async fn fetch_federated_token(credentials: Credentials) -> Result<String, AccessTokenError> {
    fetch_raw_token_from_google_sdk(credentials)
        .await
        .map_err(|e| match e {
            AccessTokenError::RefreshTokenExpired(e) => AccessTokenError::TokenExchangeFailed(e),
            other => other,
        })
}

/// Whether a failed token exchange is worth repeating after a pause: the Security Token Service
/// throttled the request, or the failure was a timeout, a connection error or a server error.
/// Rejected credentials and configuration errors are not.
fn is_transient_exchange_error(error: &AccessTokenError) -> bool {
    let credentials_error = match error {
        AccessTokenError::RefreshTokenExpired(e)
        | AccessTokenError::TokenExchangeFailed(e)
        | AccessTokenError::GoogleAuthError(e) => e,
        _ => return false,
    };
    // The SDK reports every failure as permanent once its own retries are over; what actually
    // happened is further down the chain.
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(credentials_error);
    while let Some(error) = cause {
        if error
            .downcast_ref::<CredentialsError>()
            .is_some_and(|e| e.is_transient())
            || error.to_string().contains("quota_exceeded")
        {
            return true;
        }
        cause = error.source();
    }
    false
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GenerateIdTokenRequest<'a> {
    audience: &'a str,
    include_email: bool,
}

#[derive(serde::Deserialize)]
struct GenerateIdTokenResponse {
    token: String,
}

#[derive(serde::Deserialize)]
struct GoogleApiErrorBody {
    error: GoogleApiError,
}

#[derive(serde::Deserialize)]
struct GoogleApiError {
    code: u16,
    message: String,
    #[serde(default)]
    status: String,
}

#[cfg(test)]
async fn generate_id_token(
    base_url: &str,
    service_account: &str,
    audience: &str,
    bearer: &str,
) -> Result<String, IdTokenError> {
    generate_id_token_attempt(base_url, service_account, audience, bearer)
        .await
        .map_err(|failure| failure.error)
}

/// POST `iamcredentials.generateIdToken` and return the raw JWT, or the error and whether it is
/// worth retrying. `base_url` is a parameter so tests can point it at a local server.
async fn generate_id_token_attempt(
    base_url: &str,
    service_account: &str,
    audience: &str,
    bearer: &str,
) -> Result<String, FetchFailure<IdTokenError>> {
    let url = format!("{base_url}/v1/projects/-/serviceAccounts/{service_account}:generateIdToken");
    tracing::debug!("Requesting ID token for {service_account} with audience {audience}");
    let response = reqwest::Client::new()
        .post(&url)
        .bearer_auth(bearer)
        .json(&GenerateIdTokenRequest {
            audience,
            include_email: true,
        })
        .send()
        .await
        .map_err(|e| FetchFailure {
            transient: e.is_connect() || e.is_timeout(),
            error: IdTokenError::TokenServiceError(e),
        })?;
    let status = response.status();
    if status.is_success() {
        return response
            .json::<GenerateIdTokenResponse>()
            .await
            .map(|r| r.token)
            .map_err(|e| FetchFailure::permanent(IdTokenError::InvalidResponseData(e)));
    }
    let transient = status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
    let detail = match response.json::<GoogleApiErrorBody>().await {
        Ok(body) => format!(
            "{} {}: {}",
            body.error.code, body.error.status, body.error.message
        ),
        Err(_) => status.to_string(),
    };
    let hint = if status == reqwest::StatusCode::FORBIDDEN
        || status == reqwest::StatusCode::UNAUTHORIZED
    {
        format!(
            " (the federated principal needs roles/iam.serviceAccountOpenIdTokenCreator on {service_account})"
        )
    } else {
        String::new()
    };
    Err(FetchFailure {
        transient,
        error: IdTokenError::Anyhow(anyhow::anyhow!(
            "generateIdToken on {service_account} failed: {detail}{hint}"
        )),
    })
}

#[async_trait::async_trait]
impl TokenSource for ExternalAccount {
    fn kind(&self) -> &'static str {
        "external account"
    }

    async fn credentials(&self) -> Credentials {
        match self.access_credentials().await {
            Ok(credentials) => credentials,
            Err(e) => Credentials::from(InvalidCredentials(format!(
                "invalid external account credentials: {e:#}"
            ))),
        }
    }

    async fn refresh(&self) -> anyhow::Result<()> {
        let mut writer = self.inner.write().await;
        let (credentials, federated_credentials) = if self.cache.is_some() {
            (None, None)
        } else {
            (
                Some(Self::build_credentials(&self.adc, &writer.scopes)?),
                Some(Self::build_federated_credentials(&self.adc)?),
            )
        };
        *writer = ExternalAccountInner {
            credentials,
            federated_credentials,
            scopes: writer.scopes.clone(),
        };
        Ok(())
    }

    async fn get_access_token_impl(&self) -> Result<Token, AccessTokenError> {
        let token = fetch_federated_token(self.credentials().await).await?;
        match Token::from_access_token(token.clone()).await {
            Ok(t) => Ok(t),
            Err(e) => {
                // tokeninfo may decline a federated STS token; it is still valid, only its
                // expiry is unknown.
                tracing::debug!(
                    "tokeninfo did not describe the federated access token ({e}); assuming {} of validity",
                    FALLBACK_ACCESS_TOKEN_VALIDITY
                );
                Ok(Token {
                    token,
                    expires_at: chrono::Utc::now() + FALLBACK_ACCESS_TOKEN_VALIDITY,
                })
            }
        }
    }

    async fn get_id_token_impl(&self) -> Result<Token, IdTokenError> {
        let Some(service_account) = self.id_token_service_account.as_deref() else {
            return Err(IdTokenError::Anyhow(anyhow::anyhow!(
                "Google does not issue ID tokens for federated principals. Set {ID_TOKEN_SERVICE_ACCOUNT_ENV} \
                 to a service account the principal may call generateIdToken on, or add \
                 service_account_impersonation_url to the credential file"
            )));
        };
        let Some(cache) = &self.cache else {
            return self
                .mint_id_token(service_account, false)
                .await
                .map_err(|failure| failure.error);
        };
        let scopes = self.inner.read().await.scopes.clone();
        let key = self.id_token_cache_key(service_account, &scopes);
        cache
            .get_or_fetch(&key, &self.fetch_policy, |attempt| {
                self.mint_id_token(service_account, attempt > 0)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Json;
    use axum::extract::Path;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;

    const SA: &str = "buildkite-idtoken@discord-tools-prd.iam.gserviceaccount.com";

    async fn handler(
        Path(account): Path<String>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        // axum keeps the `:generateIdToken` suffix in the path segment.
        assert_eq!(account, format!("{SA}:generateIdToken"));
        assert_eq!(body["audience"], "client-id");
        assert_eq!(body["includeEmail"], true);
        match headers.get("authorization").and_then(|h| h.to_str().ok()) {
            Some("Bearer federated-token") => (
                StatusCode::OK,
                Json(serde_json::json!({ "token": "signed.id.token" })),
            ),
            _ => (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": {
                        "code": 403,
                        "message": "Permission 'iam.serviceAccounts.getOpenIdToken' denied",
                        "status": "PERMISSION_DENIED"
                    }
                })),
            ),
        }
    }

    fn server() -> anyhow::Result<axum_test::TestServer> {
        let app =
            axum::Router::new().route("/v1/projects/-/serviceAccounts/{account}", post(handler));
        axum_test::TestServer::builder().http_transport().build(app)
    }

    fn base_url(server: &axum_test::TestServer) -> anyhow::Result<String> {
        Ok(server
            .server_address()
            .ok_or_else(|| anyhow::anyhow!("test server has no address"))?
            .to_string()
            .trim_end_matches('/')
            .to_string())
    }

    /// The token cache is only available on unix.
    #[cfg(unix)]
    mod with_cache {
        use super::*;
        use base64::Engine;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const CHILD_ENV: &str = "DTOKENZ_TEST_CONSTRUCTOR_CHILD";

        /// How often the fake Google below was asked for each thing.
        #[derive(Clone, Default)]
        struct Requests {
            exchanges: Arc<AtomicUsize>,
            mints: Arc<AtomicUsize>,
        }

        impl Requests {
            fn exchanges(&self) -> usize {
                self.exchanges.load(Ordering::SeqCst)
            }

            fn mints(&self) -> usize {
                self.mints.load(Ordering::SeqCst)
            }
        }

        /// A Security Token Service that answers with each of `sts_responses` in turn, repeating
        /// the last one, and an IAM Credentials API that mints a different ID token every time
        /// it is given the federated token.
        fn google(
            sts_responses: Vec<(StatusCode, serde_json::Value)>,
        ) -> anyhow::Result<(axum_test::TestServer, Requests)> {
            let requests = Requests::default();
            let exchanges = requests.exchanges.clone();
            let mints = requests.mints.clone();
            let app = axum::Router::new()
                .route(
                    "/v1/token",
                    post(move || {
                        let n = exchanges.fetch_add(1, Ordering::SeqCst);
                        let (status, body) = sts_responses[n.min(sts_responses.len() - 1)].clone();
                        async move { (status, Json(body)) }
                    }),
                )
                .route(
                    "/v1/projects/-/serviceAccounts/{account}",
                    post(move |headers: HeaderMap| {
                        let authorized = headers
                            .get("authorization")
                            .is_some_and(|h| h == "Bearer federated-token");
                        let n = mints.fetch_add(1, Ordering::SeqCst);
                        async move {
                            if !authorized {
                                return (StatusCode::FORBIDDEN, Json(serde_json::json!({})));
                            }
                            let now = chrono::Utc::now().timestamp();
                            let claims = serde_json::json!({
                                "iss": "https://accounts.google.com",
                                "sub": format!("mint-{n}"),
                                "iat": now,
                                "exp": now + 3600,
                            });
                            let encode = |value: &serde_json::Value| {
                                base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(value.to_string())
                            };
                            let jwt = format!(
                                "{}.{}.unsigned",
                                encode(&serde_json::json!({ "alg": "none" })),
                                encode(&claims)
                            );
                            (StatusCode::OK, Json(serde_json::json!({ "token": jwt })))
                        }
                    }),
                );
            let server = axum_test::TestServer::builder()
                .http_transport()
                .build(app)?;
            Ok((server, requests))
        }

        fn sts_success() -> (StatusCode, serde_json::Value) {
            (
                StatusCode::OK,
                serde_json::json!({
                    "access_token": "federated-token",
                    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                    "token_type": "Bearer",
                    "expires_in": 3600
                }),
            )
        }

        fn sts_throttled(status: StatusCode) -> (StatusCode, serde_json::Value) {
            (
                status,
                serde_json::json!({
                    "error": "quota_exceeded",
                    "error_description": "[Security Token Service] The request was throttled due to rate limit on the following metrics: 'Token exchange requests'. Please retry after a few seconds."
                }),
            )
        }

        /// A credential document that federates through `google`.
        fn credential_document(
            google: &axum_test::TestServer,
            dir: &std::path::Path,
        ) -> anyhow::Result<serde_json::Value> {
            let subject_token = dir.join("subject-token");
            std::fs::write(&subject_token, "subject-token")?;
            Ok(serde_json::json!({
                "type": "external_account",
                "audience": "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/buildkite/providers/buildkite-base",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "token_url": format!("{}/v1/token", base_url(google)?),
                "credential_source": { "file": subject_token, "format": { "type": "text" } },
            }))
        }

        /// Send ID token requests to `google`, and accept the unsigned tokens it mints.
        fn use_fake_google(
            account: &mut ExternalAccount,
            google: &axum_test::TestServer,
        ) -> anyhow::Result<()> {
            account.iam_credentials_url = base_url(google)?;
            account.verify_id_tokens = false;
            account.fetch_policy = FetchPolicy {
                retry_delays: vec![std::time::Duration::from_millis(5); 3],
                ..FetchPolicy::default()
            };
            Ok(())
        }

        /// An external account federating through `google`, caching in `dir` if `cached`. Each
        /// call stands for a new process of the same job.
        fn account(
            google: &axum_test::TestServer,
            dir: &tempfile::TempDir,
            cached: bool,
        ) -> anyhow::Result<ExternalAccount> {
            let adc = match serde_json::from_value(credential_document(google, dir.path())?)? {
                ApplicationDefaultCredentials::ExternalAccount(adc) => adc,
                other => anyhow::bail!("expected an external account, got {other:?}"),
            };
            let cache = if cached {
                Some(
                    TokenCache::new(dir.path().join("cache"))
                        .ok_or_else(|| anyhow::anyhow!("cache should be enabled"))?,
                )
            } else {
                None
            };
            let mut account = ExternalAccount::from_details(
                &crate::CLOUD_SDK_CONFIG,
                adc,
                vec!["openid".to_string()],
                Some(SA.to_string()),
                cache,
                "/job/credentials.json:1:2".to_string(),
            )?;
            use_fake_google(&mut account, google)?;
            Ok(account)
        }

        #[tokio::test]
        async fn id_token_is_minted_once_and_then_served_from_the_cache() -> anyhow::Result<()> {
            let (google, requests) = google(vec![sts_success()])?;
            let dir = tempfile::tempdir()?;

            let first = account(&google, &dir, true)?.get_id_token_impl().await?;
            let second = account(&google, &dir, true)?.get_id_token_impl().await?;

            assert_eq!(second.token, first.token);
            assert_eq!(second.expires_at, first.expires_at);
            // Give anything running in the background the chance to show itself.
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            assert_eq!(requests.exchanges(), 1);
            assert_eq!(requests.mints(), 1);
            Ok(())
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn accounts_starting_together_mint_one_id_token() -> anyhow::Result<()> {
            let (google, requests) = google(vec![sts_success()])?;
            let dir = tempfile::tempdir()?;
            let accounts = (0..8)
                .map(|_| account(&google, &dir, true))
                .collect::<anyhow::Result<Vec<_>>>()?;

            let tasks: Vec<_> = accounts
                .into_iter()
                .map(|account| tokio::spawn(async move { account.get_id_token_impl().await }))
                .collect();
            let mut tokens = Vec::new();
            for task in tasks {
                tokens.push(task.await??.token);
            }

            tokens.dedup();
            assert_eq!(tokens.len(), 1);
            assert_eq!(requests.exchanges(), 1);
            assert_eq!(requests.mints(), 1);
            Ok(())
        }

        #[tokio::test]
        async fn without_a_cache_every_account_mints_its_own() -> anyhow::Result<()> {
            let (google, requests) = google(vec![sts_success()])?;
            let dir = tempfile::tempdir()?;
            let first_account = account(&google, &dir, false)?;
            {
                let inner = first_account.inner.read().await;
                assert!(inner.credentials.is_some());
                assert!(inner.federated_credentials.is_some());
            }

            let first = first_account.get_id_token_impl().await?;
            let second = account(&google, &dir, false)?.get_id_token_impl().await?;

            assert_ne!(second.token, first.token);
            assert_eq!(requests.mints(), 2);
            assert!(!dir.path().join("cache").exists());
            Ok(())
        }

        #[tokio::test]
        async fn id_token_cache_key_follows_the_identity() -> anyhow::Result<()> {
            let (google, _) = google(vec![sts_success()])?;
            let dir = tempfile::tempdir()?;
            let account = account(&google, &dir, true)?;
            let scopes = ["openid".to_string(), "email".to_string()];
            let key = account.id_token_cache_key(SA, &scopes);

            assert_eq!(key.credential_audience, account.adc.audience);
            assert_eq!(key.credential_file, "/job/credentials.json:1:2");
            assert_eq!(key.service_account.as_deref(), Some(SA));
            assert_eq!(key.token_audience, crate::CLOUD_SDK_CONFIG.web.client_id);
            assert_eq!(key.scopes, ["email", "openid"]);
            // Scope order does not matter, but anything else in the credential file does.
            let reordered = ["email".to_string(), "openid".to_string()];
            assert_eq!(key, account.id_token_cache_key(SA, &reordered));
            let mut other = account;
            other.adc.credential_source = serde_json::json!({ "file": "/another/job/token" });
            assert_ne!(
                key.credential_sha256,
                other.id_token_cache_key(SA, &scopes).credential_sha256
            );
            Ok(())
        }

        #[tokio::test]
        async fn another_credential_file_with_the_same_contents_is_not_served() -> anyhow::Result<()>
        {
            let (google, requests) = google(vec![sts_success()])?;
            let dir = tempfile::tempdir()?;
            let first = account(&google, &dir, true)?.get_id_token_impl().await?;

            let mut next_job = account(&google, &dir, true)?;
            next_job.credential_file = "/job/credentials.json:3:4".to_string();
            let second = next_job.get_id_token_impl().await?;

            assert_ne!(second.token, first.token);
            assert_eq!(requests.mints(), 2);
            Ok(())
        }

        #[test]
        fn credential_file_identity_changes_when_the_file_is_rewritten() -> anyhow::Result<()> {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("credentials.json");
            let identity = |path: &std::path::Path| -> anyhow::Result<String> {
                Ok(credential_file_identity(
                    path,
                    std::fs::metadata(path)?.modified()?,
                ))
            };
            std::fs::write(&path, "{}")?;
            let first = identity(&path)?;
            assert_eq!(identity(&path)?, first);
            // The same file by another name.
            std::fs::create_dir(dir.path().join("sub"))?;
            let roundabout = dir.path().join("sub").join("..").join("credentials.json");
            assert_eq!(identity(&roundabout)?, first);

            // What a later job's hook does: a new file in the old one's place.
            let replacement = dir.path().join("credentials.json.new");
            std::fs::write(&replacement, "{}")?;
            std::fs::rename(&replacement, &path)?;
            assert_ne!(identity(&path)?, first);
            Ok(())
        }

        #[tokio::test]
        async fn throttled_exchange_is_retried() -> anyhow::Result<()> {
            for status in [StatusCode::TOO_MANY_REQUESTS, StatusCode::FORBIDDEN] {
                let (google, requests) = google(vec![
                    sts_throttled(status),
                    sts_throttled(status),
                    sts_success(),
                ])?;
                let dir = tempfile::tempdir()?;

                let token = account(&google, &dir, true)?.get_id_token_impl().await?;

                assert!(!token.token.is_empty());
                assert_eq!(requests.exchanges(), 3, "{status}");
                assert_eq!(requests.mints(), 1, "{status}");
            }
            Ok(())
        }

        #[tokio::test]
        async fn exchange_throttled_for_good_fails_once_for_everyone() -> anyhow::Result<()> {
            let (google, requests) = google(vec![sts_throttled(StatusCode::TOO_MANY_REQUESTS)])?;
            let dir = tempfile::tempdir()?;

            let first = account(&google, &dir, true)?.get_id_token_impl().await;
            let second = account(&google, &dir, true)?.get_id_token_impl().await;

            let (Err(first), Err(second)) = (first, second) else {
                anyhow::bail!("expected both to fail");
            };
            assert!(format!("{first:#}").contains("quota_exceeded"), "{first:#}");
            assert!(second.to_string().contains("another dtokenz process"));
            assert!(second.to_string().contains("quota_exceeded"), "{second}");
            // The first attempt and three retries of the first caller; none for the second.
            assert_eq!(requests.exchanges(), 4);
            assert_eq!(requests.mints(), 0);
            Ok(())
        }

        #[tokio::test]
        async fn rejected_exchange_is_not_retried() -> anyhow::Result<()> {
            for status in [StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN] {
                let (google, requests) = google(vec![(
                    status,
                    serde_json::json!({
                        "error": "unauthorized_client",
                        "error_description": "The given credential is rejected by the attribute condition."
                    }),
                )])?;
                let dir = tempfile::tempdir()?;

                let result = account(&google, &dir, true)?.get_id_token_impl().await;

                assert!(result.is_err());
                assert_eq!(requests.exchanges(), 1, "{status}");
            }
            Ok(())
        }

        /// Not a test of its own: [`public_constructor_follows_the_environment`] runs this test
        /// binary with `CHILD_ENV` set, because [`ExternalAccount::new`] reads the environment
        /// of the process.
        #[tokio::test]
        async fn public_constructor_child() -> anyhow::Result<()> {
            let Ok(mode) = std::env::var(CHILD_ENV) else {
                return Ok(());
            };
            let credentials = std::path::PathBuf::from(
                std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS")
                    .ok_or_else(|| anyhow::anyhow!("no credential file named"))?,
            );
            let input = credentials
                .parent()
                .ok_or_else(|| anyhow::anyhow!("credential file has no directory"))?;
            let (google, requests) = google(vec![sts_success()])?;
            std::fs::write(
                &credentials,
                credential_document(&google, input)?.to_string(),
            )?;

            let new_account = || async {
                let mut account =
                    ExternalAccount::new(&crate::CLOUD_SDK_CONFIG, &["openid".to_string()])
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("expected an external account"))?;
                use_fake_google(&mut account, &google)?;
                Ok::<_, anyhow::Error>(account)
            };
            let first_account = new_account().await?;
            assert_eq!(first_account.id_token_service_account(), Some(SA));
            let built = first_account.inner.read().await.credentials.is_some();
            let first = first_account.get_id_token_impl().await?;
            let second = new_account().await?.get_id_token_impl().await?;

            match mode.as_str() {
                "uncached" => {
                    assert!(first_account.cache.is_none());
                    assert!(built);
                    assert_ne!(second.token, first.token);
                    assert_eq!(requests.mints(), 2);
                }
                "cached" => {
                    assert!(first_account.cache.is_some());
                    assert!(!built);
                    assert!(first_account.credential_file.starts_with(&format!(
                        "{}:",
                        std::fs::canonicalize(&credentials)?.display()
                    )));
                    assert_eq!(second.token, first.token);
                    assert_eq!(requests.exchanges(), 1);
                    assert_eq!(requests.mints(), 1);
                }
                other => anyhow::bail!("unknown mode {other}"),
            }
            std::fs::write(input.join("child-finished"), mode)?;
            Ok(())
        }

        #[test]
        fn public_constructor_follows_the_environment() -> anyhow::Result<()> {
            let files_under = |dir: &std::path::Path| -> anyhow::Result<Vec<String>> {
                let mut names = Vec::new();
                for entry in std::fs::read_dir(dir)? {
                    names.push(entry?.file_name().to_string_lossy().into_owned());
                }
                names.sort();
                Ok(names)
            };
            for mode in ["uncached", "cached"] {
                let dir = tempfile::tempdir()?;
                let (input, home, cache) = (
                    dir.path().join("input"),
                    dir.path().join("home"),
                    dir.path().join("cache"),
                );
                std::fs::create_dir(&input)?;
                std::fs::create_dir(&home)?;
                let mut child = std::process::Command::new(std::env::current_exe()?);
                child
                    .args([
                        "--exact",
                        "external_account::tests::with_cache::public_constructor_child",
                        "--test-threads=1",
                    ])
                    .env(CHILD_ENV, mode)
                    .env("HOME", &home)
                    .env(
                        "GOOGLE_APPLICATION_CREDENTIALS",
                        input.join("credentials.json"),
                    )
                    .env(ID_TOKEN_SERVICE_ACCOUNT_ENV, SA)
                    .env_remove(CACHE_DIR_ENV);
                if mode == "cached" {
                    child.env(CACHE_DIR_ENV, &cache);
                }
                let output = child.output()?;
                assert!(
                    output.status.success(),
                    "{mode}: {}",
                    String::from_utf8_lossy(&output.stdout)
                );
                assert_eq!(std::fs::read_to_string(input.join("child-finished"))?, mode);

                // Nothing in the home directory either way; a cache only when one was named.
                assert_eq!(files_under(&home)?, Vec::<String>::new(), "{mode}");
                if mode == "cached" {
                    let names = files_under(&cache)?;
                    assert_eq!(names.len(), 2, "{names:?}");
                    assert!(names[0].ends_with(".json") && names[1].ends_with(".lock"));
                } else {
                    assert!(!cache.exists());
                    assert_eq!(
                        files_under(dir.path())?,
                        ["home".to_string(), "input".to_string()]
                    );
                }
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn generate_id_token_failures_are_classified() -> anyhow::Result<()> {
        let app = axum::Router::new().route(
            "/v1/projects/-/serviceAccounts/{account}",
            post(|Path(account): Path<String>| async move {
                let status = match account.split('@').next() {
                    Some("throttled") => StatusCode::TOO_MANY_REQUESTS,
                    Some("unavailable") => StatusCode::SERVICE_UNAVAILABLE,
                    Some("missing") => StatusCode::NOT_FOUND,
                    _ => StatusCode::FORBIDDEN,
                };
                (status, Json(serde_json::json!({})))
            }),
        );
        let server = axum_test::TestServer::builder()
            .http_transport()
            .build(app)?;
        for (account, transient) in [
            ("throttled", true),
            ("unavailable", true),
            ("missing", false),
            ("denied", false),
        ] {
            let account = format!("{account}@p.iam.gserviceaccount.com:generateIdToken");
            let result =
                generate_id_token_attempt(&base_url(&server)?, &account, "client-id", "t").await;
            let Err(failure) = result else {
                anyhow::bail!("expected an error");
            };
            assert_eq!(failure.transient, transient, "{account}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn generate_id_token_returns_the_jwt() -> anyhow::Result<()> {
        let server = server()?;
        let jwt =
            generate_id_token(&base_url(&server)?, SA, "client-id", "federated-token").await?;
        assert_eq!(jwt, "signed.id.token");
        Ok(())
    }

    #[tokio::test]
    async fn generate_id_token_explains_permission_denied() -> anyhow::Result<()> {
        let server = server()?;
        let err = match generate_id_token(&base_url(&server)?, SA, "client-id", "wrong").await {
            Ok(_) => anyhow::bail!("expected an error"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("403 PERMISSION_DENIED"), "{err}");
        assert!(err.contains("serviceAccountOpenIdTokenCreator"), "{err}");
        assert!(err.contains(SA), "{err}");
        Ok(())
    }
}
