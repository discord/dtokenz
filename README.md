# Dtokenz - Fast and Easy Token Fetching for GCP

## What is this?

The`dtokenz` rust crate adds a higher level abstraction over [google-cloud-auth](https://docs.rs/google-cloud-auth/latest/google_cloud_auth/) that makes configuration and use simpler.

The goal of this rust library is to make retrieving an authentication token for use in other binaries as simple as possible, regardless of the environment that it is being called in, and with as little interactivity as possible. This simplification of the API is a key advantage over other tools like [gcloud](https://docs.cloud.google.com/sdk/gcloud) and [oauth2l](https://github.com/google/oauth2l), where each type of account (service account, MDS client, etc) have different interfaces, and have to be taken into account for every client application. At the same time, this library also makes it so that the [GCP rust library](https://github.com/googleapis/google-cloud-rust) can still be used with its own [native authentication types](https://docs.rs/google-cloud-auth/latest/google_cloud_auth/credentials/struct.Credentials.html).

This library supports fetching both [access tokens](https://docs.cloud.google.com/docs/authentication/token-types#access-tokens) and [id tokens](https://cloud.google.com/docs/authentication/token-types#id) for:

- Authorized Users (individuals in a GCP organization)
- Service Accounts via private key
- Service Accounts via Google Metadata Service for hosts running in GCP.
- External accounts ([Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation)), e.g. CI jobs federating a Buildkite or GitHub OIDC token.

The main entry point to this library is the `auto_detect`/`auto_detect_singleton` method. The only configuration needed is an instance of `OauthConfig`. By default we provide the Google SDK one.

Very roughly, this method tries to figure out the least obtrusive way to fetch a token possible. The order it tries is:

- Non-expired Authorized User credentials
- External account application default credentials
- Service account application default credentials
- The GCP Metadata service
- Authorized User credentials, created / refreshed potentially interactively.

The more detailed heuristic is:

- Attempt to load authorized user credentials from disk. If they are present and NOT EXPIRED then return that authorized user.
- If the file is an `external_account`, return an `ExternalAccount` client. Access tokens come from the Security Token Service. ID tokens are minted with `generateIdToken` on the service account in `service_account_impersonation_url`, or the one in `DTOKENZ_ID_TOKEN_SERVICE_ACCOUNT` if the file has none; the federated principal needs `roles/iam.serviceAccountOpenIdTokenCreator` on it.
- Attempt to load service account json from GOOGLE_APPLICATION_CREDENTIALS or application_default_credentials.json (in ~/.config/gcloud/application_default_credentials.json). If the json file exists and has the right account type in it, then a service account client will be returned.
- If GOOGLE_APPLICATION_CREDENTIALS is not set, attempt to see if there is a metadata service, and use that if possible. This will prefer service accounts on e.g. GCP hosts, so if a specific authorized user account is needed, do not use this method.
- If after all of that, we still don't have a client, attempt to get an authorized user client. If `interactive` is true, then if no credentials are already configured, the web flow will be initialized. If `interactive` is false, an error will be returned. See `AuthorizedUser` for more details about how interactive authentication works.

## Caching external account ID tokens

An external account client exchanges tokens with Google every time a process starts. A tool that is run many times in a row, such as a Bazel credential helper, can exhaust the Security Token Service quota that way. To share ID tokens between the processes of one job, set `DTOKENZ_CACHE_DIR` to the absolute path of a directory.

> **The directory must be private to one job or identity, and deleted with it.** Tokens are stored there in plain text. A cached token is tied to the credential file, not to the subject that file federates as: finding out the subject means running the credential's executable in every process, which is the work the cache exists to avoid. Never point jobs with different identities at one directory. The cache key described below narrows the damage if that happens; it does not make it safe.

With the variable set:

- ID tokens are stored in files with mode 0600 and reused until four minutes before they expire. Access tokens are never stored.
- A token is only reused for the same credential file (its contents, canonical path, inode and modification time), service account, OAuth client id and scopes. So a job that writes a new credential file does not get a token cached for an earlier file. The key does not tell identities apart: jobs that read one credential file that none of them rewrites, or a copy that keeps the path, inode and modification time, have the same key, and share both the token and a recorded failure.
- A file lock lets one process fetch while the others wait for its token.
- A throttled exchange (`quota_exceeded`) or other transient failure is retried up to three times. After a failure, other processes fail without trying for 15 seconds.
- One call takes 20 seconds at most, counting the wait for another process, the fetch and its retries. A request still unanswered then is abandoned. Running the credential's executable counts towards that time. The limit also applies when the directory cannot be used.
- The directory is created with mode 0700 if it is missing. It is not used if it is a symbolic link, is owned by another user, or is accessible by other users. Cache files that are links, or that other users can access, are ignored.

If the directory cannot be used, the process logs a warning that starts `dtokenz token cache DISABLED`, names the directory and the reason, and fetches its own tokens. Look for that line if the quota errors come back.

Without `DTOKENZ_CACHE_DIR` nothing is cached or retried. The cache is only available on unix.

## Web auth flow

If dtokenz attempts to initiate an interactive user authentication, it will:

- Start up a webserver on port 127.0.0.1:8286
- Tell the user via stderr / /dev/tty the URL that is about to be opened (this message is customizable)
- Open a browser tab, launching into the [web authentication flow](https://developers.google.com/identity/protocols/oauth2/web-server).
- Once the user has logged in, dtokenz stores the refresh token amongst other information like the expiration date and proceeds.
- Future invocations should be automatically refreshed if possible. If the refresh operation fails, an interactive flow is launched again.

## Example

```rust,no_run
use dtokenz::{TokenSource, CLOUD_SDK_CONFIG, auto_detect_singleton};
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let interactive_auth_message = "Opening browser to %url%";
    let token_source = auto_detect_singleton(
           CLOUD_SDK_CONFIG.clone(),
           &CLOUD_SDK_CONFIG.web.default_scopes,
           true,
           interactive_auth_message,
    ).await?;
    let access_token = token_source.get_access_token().await?;
    let id_token = token_source.get_id_token().await?;
    eprintln!("Got access token {}, id token {}", access_token.token, id_token.token);
    Ok(())
}
```
