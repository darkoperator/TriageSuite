//! The latest release of a repository on GitHub, and downloads from it.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ureq::{Agent, AgentBuilder, Response};
use url::{Host, Url};

use crate::ToolsError;

const API: &str = "https://api.github.com";
/// The product and its version, and nothing about who runs it.
const USER_AGENT: &str = concat!("TriageSuite/", env!("CARGO_PKG_VERSION"));
const REDIRECTS: usize = 5;
/// A network may drop what is sent to GitHub without a word, and `tools status`
/// is what a window waits for.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest wait for more data, not for a whole download.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// A repository's latest release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    /// The tag without its leading `v`.
    pub version: String,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub name: String,
    /// Where to download it (`browser_download_url`).
    pub url: String,
    pub size: u64,
    /// In lower-case hex. `None` when GitHub gives no SHA-256 for it.
    pub sha256: Option<String>,
}

#[derive(Deserialize)]
struct ReleaseJson {
    tag_name: String,
    assets: Vec<AssetJson>,
}

#[derive(Deserialize)]
struct AssetJson {
    name: String,
    browser_download_url: String,
    size: u64,
    digest: Option<String>,
}

#[derive(Deserialize)]
struct RepoJson {
    default_branch: String,
}

/// A client of GitHub's API. Not `Debug`: it holds the user's token.
pub struct Github {
    base: String,
    token: Option<String>,
    no_proxy: String,
    direct: Agent,
    /// Goes through the proxy that the environment names, if any.
    proxied: Agent,
}

impl Github {
    /// The API at `TRIAGE_TOOLS_GITHUB_API` or GitHub's own, with the token in
    /// `GITHUB_TOKEN` if there is one.
    pub fn from_env() -> Github {
        Github::from_vars(|name| std::env::var(name).ok())
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Github {
        let set = |name| {
            var(name)
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty())
        };
        let mut github = Github::new(
            set("TRIAGE_TOOLS_GITHUB_API").unwrap_or_else(|| API.to_string()),
            set("GITHUB_TOKEN"),
        );
        github.no_proxy = set("NO_PROXY")
            .or_else(|| set("no_proxy"))
            .unwrap_or_default();
        github
    }

    /// The API at `base`, whatever the environment says about it.
    pub fn new(base: impl Into<String>, token: Option<String>) -> Github {
        let agent = |proxy| {
            AgentBuilder::new()
                .try_proxy_from_env(proxy)
                .user_agent(USER_AGENT)
                .timeout_connect(CONNECT_TIMEOUT)
                .timeout_read(READ_TIMEOUT)
                // `get` follows them, to choose the proxy and the token anew.
                .redirects(0)
                .build()
        };
        Github {
            base: base.into().trim_end_matches('/').to_string(),
            token,
            no_proxy: String::new(),
            direct: agent(false),
            proxied: agent(true),
        }
    }

    /// The latest release of `repo` (`owner/name`).
    pub fn latest(&self, repo: &str) -> Result<Release, ToolsError> {
        let release: ReleaseJson = self.api(&format!("repos/{repo}/releases/latest"))?;
        let tag = release.tag_name;
        Ok(Release {
            version: tag.strip_prefix('v').unwrap_or(&tag).to_string(),
            tag,
            assets: release
                .assets
                .into_iter()
                .map(|asset| Asset {
                    name: asset.name,
                    url: asset.browser_download_url,
                    size: asset.size,
                    sha256: asset.digest.as_deref().and_then(sha256_of),
                })
                .collect(),
        })
    }

    pub fn default_branch(&self, repo: &str) -> Result<String, ToolsError> {
        let repo: RepoJson = self.api(&format!("repos/{repo}"))?;
        Ok(repo.default_branch)
    }

    /// Downloads `asset` to `to`, which must not exist, and returns its
    /// SHA-256. A file that is not the one GitHub published is not kept.
    ///
    /// `progress` is told the bytes so far and the bytes in all.
    pub fn download(
        &self,
        asset: &Asset,
        to: &Path,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<String, ToolsError> {
        let Some(expected) = &asset.sha256 else {
            return Err(ToolsError::Digest {
                expected: "none".to_string(),
                actual: "not downloaded".to_string(),
            });
        };
        let response = self.get(&asset.url)?;
        let mut progress = |done| progress(done, asset.size);
        save(response, &asset.url, to, Some(expected), &mut progress)
    }

    /// Downloads the files of `branch` as a zip to `to`, which must not exist,
    /// and returns its SHA-256. GitHub publishes no digest to check it against.
    ///
    /// Everything in the zip is under one folder, which GitHub names after the
    /// owner, the repository and the commit.
    ///
    /// `progress` is told the bytes so far and the bytes in all, 0 when GitHub
    /// does not say.
    pub fn archive(
        &self,
        repo: &str,
        branch: &str,
        to: &Path,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<String, ToolsError> {
        let url = format!("{}/repos/{repo}/zipball/{branch}", self.base);
        let response = self.get(&url)?;
        let total = response
            .header("Content-Length")
            .and_then(|length| length.parse().ok())
            .unwrap_or(0);
        save(response, &url, to, None, &mut |done| progress(done, total))
    }

    fn api<T: DeserializeOwned>(&self, path: &str) -> Result<T, ToolsError> {
        let url = format!("{}/{path}", self.base);
        let body = self.get(&url)?.into_reader();
        serde_json::from_reader(body).map_err(|e| {
            if e.is_io() {
                ToolsError::Network(format!("{url}: {e}"))
            } else {
                ToolsError::BadJson {
                    origin: url,
                    message: e.to_string(),
                }
            }
        })
    }

    /// Requests `url`, following redirects. The token goes to the API only:
    /// downloads are on other hosts, which need none.
    fn get(&self, url: &str) -> Result<Response, ToolsError> {
        let parse = |text: &str| {
            Url::parse(text).map_err(|e| ToolsError::Network(format!("{url} is not a URL: {e}")))
        };
        let api = parse(&self.base)?.origin();
        let mut at = parse(url)?;
        // Not the whole address: a redirect's query can hold a signature.
        let mut shown = url.to_string();
        for _ in 0..=REDIRECTS {
            let agent = if bypasses_proxy(&at, &self.no_proxy) {
                &self.direct
            } else {
                &self.proxied
            };
            let mut request = agent.request_url("GET", &at);
            if let Some(token) = self.token.as_ref().filter(|_| at.origin() == api) {
                // ureq would repeat the token in its error.
                if !token.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(ToolsError::Network(
                        "GITHUB_TOKEN holds characters that no token has".to_string(),
                    ));
                }
                request = request.set("Authorization", &format!("Bearer {token}"));
            }
            let response = request.call().map_err(|e| request_error(&shown, e))?;
            if !(300..400).contains(&response.status()) {
                return Ok(response);
            }
            let next = response
                .header("Location")
                .and_then(|location| at.join(location).ok())
                // What came over TLS must not go on without it.
                .filter(|next| next.scheme() == "https" || at.scheme() == "http")
                .ok_or_else(|| {
                    ToolsError::Network(format!("{shown}: redirected to nowhere usable"))
                })?;
            shown = format!(
                "{url} (redirected to {})",
                next.host_str().unwrap_or_default()
            );
            at = next;
        }
        Err(ToolsError::Network(format!("{url}: too many redirects")))
    }
}

fn request_error(shown: &str, error: ureq::Error) -> ToolsError {
    match error {
        ureq::Error::Status(403 | 429, response)
            if response.header("X-RateLimit-Remaining") == Some("0") =>
        {
            ToolsError::RateLimited
        }
        ureq::Error::Status(status, _) => ToolsError::Network(format!("{shown}: HTTP {status}")),
        ureq::Error::Transport(e) => {
            let mut message = format!("{shown}: {}", e.kind());
            if let Some(detail) = e.message() {
                message.push_str(&format!(": {detail}"));
            }
            if let Some(cause) = std::error::Error::source(&e) {
                message.push_str(&format!(": {cause}"));
            }
            ToolsError::Network(message)
        }
    }
}

/// Writes a response's body to the new file `to` and returns its SHA-256.
/// Nothing is left at `to` unless all of it arrived and is as `expected`.
fn save(
    response: Response,
    url: &str,
    to: &Path,
    expected: Option<&str>,
    progress: &mut dyn FnMut(u64),
) -> Result<String, ToolsError> {
    let mut file = File::create_new(to).map_err(ToolsError::io(to))?;
    let result = copy(response, url, &mut file, to, progress).and_then(|actual| match expected {
        Some(expected) if expected != actual => Err(ToolsError::Digest {
            expected: expected.to_string(),
            actual,
        }),
        _ => Ok(actual),
    });
    drop(file);
    if result.is_err() {
        // The error that matters is the one that led here.
        let _ = fs::remove_file(to);
    }
    result
}

fn copy(
    response: Response,
    url: &str,
    file: &mut File,
    to: &Path,
    progress: &mut dyn FnMut(u64),
) -> Result<String, ToolsError> {
    let mut body = response.into_reader();
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    let mut done = 0;
    loop {
        let read = match body.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ToolsError::Network(format!("{url}: {e}"))),
        };
        hasher.update(&buffer[..read]);
        file.write_all(&buffer[..read])
            .map_err(ToolsError::io(to))?;
        done += read as u64;
        progress(done);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// The SHA-256 in an asset's `digest`, which names its algorithm.
fn sha256_of(digest: &str) -> Option<String> {
    digest
        .strip_prefix("sha256:")
        .map(|hex| hex.to_ascii_lowercase())
}

/// Whether `url` is reached without the proxy: `NO_PROXY` lists its host or a
/// domain it is in, or it is on this machine. ureq only reads the variables
/// that name a proxy.
fn bypasses_proxy(url: &Url, no_proxy: &str) -> bool {
    let host = match url.host() {
        Some(Host::Domain("localhost")) => return true,
        Some(Host::Ipv4(ip)) if ip.is_loopback() => return true,
        Some(Host::Ipv6(ip)) if ip.is_loopback() => return true,
        Some(host) => host.to_string(),
        None => return false,
    };
    no_proxy.split(',').map(str::trim).any(|entry| {
        let (name, port) = match entry.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') => (name, Some(port)),
            _ => (entry, None),
        };
        let name = name.trim_start_matches("*.").trim_start_matches('.');
        let name = name.to_ascii_lowercase();
        let in_domain = host
            .strip_suffix(&name)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'));
        entry == "*"
            || (!name.is_empty()
                && in_domain
                && port.is_none_or(|port| port.parse().ok() == url.port_or_known_default()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_testkit::fake_github::{FakeGithub, Fault};

    const REPO: &str = "Yamato-Security/hayabusa";
    const ZIP: &str = "hayabusa-4.5.2-win-x64.zip";

    /// Larger than what one read returns, so that a download is under way
    /// when it fails.
    fn contents() -> Vec<u8> {
        (0..300_000_u32).map(|i| (i % 251) as u8).collect()
    }

    fn sha256(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn fake() -> (FakeGithub, Github) {
        let fake = FakeGithub::start();
        fake.set_release(REPO, "v4.5.2", vec![(ZIP.to_string(), contents())]);
        let github = Github::new(fake.base_url(), None);
        (fake, github)
    }

    #[test]
    fn latest_reads_version_assets_and_digests() {
        let (fake, github) = fake();
        let asset = Asset {
            name: ZIP.to_string(),
            url: format!("{}/{REPO}/releases/download/v4.5.2/{ZIP}", fake.files_url()),
            size: 300_000,
            sha256: Some(sha256(&contents())),
        };
        let release = github.latest(REPO).unwrap();
        assert_eq!(release.tag, "v4.5.2");
        assert_eq!(release.version, "4.5.2");
        assert_eq!(release.assets, std::slice::from_ref(&asset));

        fake.set_fault(Some(Fault::NoDigest));
        let release = github.latest(REPO).unwrap();
        let sha256 = None;
        assert_eq!(release.assets, [Asset { sha256, ..asset }]);
    }

    #[test]
    fn only_a_sha256_digest_counts() {
        assert_eq!(sha256_of("sha256:AB12"), Some("ab12".to_string()));
        assert_eq!(sha256_of("sha512:ab12"), None);
        assert_eq!(sha256_of("ab12"), None);
    }

    #[test]
    fn a_download_is_saved_and_its_progress_told() {
        let (_fake, github) = fake();
        let asset = github.latest(REPO).unwrap().assets.remove(0);
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("Ana María.zip");
        let mut told = Vec::new();
        let hash = github
            .download(&asset, &to, &mut |done, total| told.push((done, total)))
            .unwrap();
        assert_eq!(hash, sha256(&contents()));
        assert_eq!(fs::read(&to).unwrap(), contents());
        assert!(told.len() > 1 && told.is_sorted(), "{told:?}");
        assert_eq!(told.last(), Some(&(300_000, 300_000)));
    }

    #[test]
    fn a_wrong_digest_is_refused_and_the_partial_file_removed() {
        let (fake, github) = fake();
        fake.set_fault(Some(Fault::WrongDigest));
        let asset = github.latest(REPO).unwrap().assets.remove(0);
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join(ZIP);
        match github.download(&asset, &to, &mut |_, _| {}) {
            Err(ToolsError::Digest { expected, actual }) => {
                assert_eq!(Some(expected), asset.sha256);
                assert_eq!(actual, sha256(&contents()));
            }
            other => panic!("{other:?}"),
        }
        assert!(!to.exists());
    }

    #[test]
    fn a_missing_digest_is_refused() {
        let (fake, github) = fake();
        fake.set_fault(Some(Fault::NoDigest));
        let asset = github.latest(REPO).unwrap().assets.remove(0);
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join(ZIP);
        let error = github.download(&asset, &to, &mut |_, _| {}).unwrap_err();
        assert!(
            matches!(&error, ToolsError::Digest { expected, .. } if expected == "none"),
            "{error:?}"
        );
        assert!(error.to_string().contains("no SHA-256"), "{error}");
        assert!(!to.exists());
        // Refused before anything was fetched.
        assert!(fake.requests().iter().all(|r| r.server == fake.base_url()));
    }

    #[test]
    fn rate_limit_is_reported_as_such() {
        let (fake, github) = fake();
        fake.set_fault(Some(Fault::RateLimited));
        let error = github.latest(REPO).unwrap_err();
        assert!(matches!(error, ToolsError::RateLimited), "{error:?}");
        assert!(error.to_string().contains("GITHUB_TOKEN"), "{error}");
    }

    #[test]
    fn a_dropped_connection_is_a_network_error_and_leaves_no_file() {
        let (fake, github) = fake();
        let asset = github.latest(REPO).unwrap().assets.remove(0);
        fake.set_fault(Some(Fault::DropMidBody));
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join(ZIP);
        let mut had_file = false;
        let error = github
            .download(&asset, &to, &mut |_, _| had_file |= to.exists())
            .unwrap_err();
        assert!(matches!(error, ToolsError::Network(_)), "{error:?}");
        assert!(had_file, "the connection dropped before the file was begun");
        assert!(!to.exists());
    }

    #[test]
    fn what_github_does_not_have_is_a_network_error() {
        let (_fake, github) = fake();
        for error in [
            github.latest("Yamato-Security/absent").unwrap_err(),
            Github::new("not a url", None).latest(REPO).unwrap_err(),
        ] {
            assert!(matches!(error, ToolsError::Network(_)), "{error:?}");
        }
    }

    #[test]
    fn an_existing_file_is_not_downloaded_over() {
        let (_fake, github) = fake();
        let asset = github.latest(REPO).unwrap().assets.remove(0);
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join(ZIP);
        fs::write(&to, "mine").unwrap();
        let result = github.download(&asset, &to, &mut |_, _| {});
        assert!(matches!(result, Err(ToolsError::Io { .. })), "{result:?}");
        assert_eq!(fs::read_to_string(&to).unwrap(), "mine");
    }

    #[test]
    fn a_branch_archive_is_downloaded_through_its_redirect() {
        let (fake, github) = fake();
        let repo = "Yamato-Security/hayabusa-rules";
        fake.set_archive(repo, "main", contents());
        assert_eq!(github.default_branch(repo).unwrap(), "main");
        let tmp = tempfile::tempdir().unwrap();
        let to = tmp.path().join("rules.zip");
        let hash = github.archive(repo, "main", &to, &mut |_, _| {}).unwrap();
        assert_eq!(hash, sha256(&contents()));
        assert_eq!(fs::read(&to).unwrap(), contents());
    }

    #[test]
    fn the_token_goes_to_the_api_and_nowhere_else() {
        let fake = FakeGithub::start();
        fake.set_archive(REPO, "main", contents());
        let github = Github::new(fake.base_url(), Some("t0ken".to_string()));
        let tmp = tempfile::tempdir().unwrap();
        github
            .archive(REPO, "main", &tmp.path().join("a.zip"), &mut |_, _| {})
            .unwrap();
        let requests = fake.requests();
        let sent: Vec<_> = requests
            .iter()
            .map(|r| (r.server.clone(), r.header("Authorization")))
            .collect();
        assert_eq!(
            sent,
            [
                (fake.base_url(), Some("Bearer t0ken")),
                (fake.files_url(), None)
            ]
        );
        let agent = concat!("TriageSuite/", env!("CARGO_PKG_VERSION"));
        for request in &requests {
            assert_eq!(request.header("User-Agent"), Some(agent));
        }
    }

    #[test]
    fn a_malformed_token_is_not_repeated_in_the_error() {
        let (fake, _) = fake();
        let github = Github::new(fake.base_url(), Some("se\ncret".to_string()));
        let error = github.latest(REPO).unwrap_err().to_string();
        assert!(error.contains("GITHUB_TOKEN"), "{error}");
        assert!(!error.contains("cret"), "{error}");
    }

    #[test]
    fn the_environment_names_the_api_and_the_token() {
        let github = Github::from_vars(|_| None);
        assert_eq!(github.base, "https://api.github.com");
        assert_eq!(github.token, None);
        let github = Github::from_vars(|name| match name {
            "TRIAGE_TOOLS_GITHUB_API" => Some("http://127.0.0.1:9/".to_string()),
            "GITHUB_TOKEN" => Some(" t0ken\n".to_string()),
            _ => None,
        });
        assert_eq!(github.base, "http://127.0.0.1:9");
        assert_eq!(github.token.as_deref(), Some("t0ken"));
        // Set but empty is how a shell or CI says "none".
        let github = Github::from_vars(|_| Some(String::new()));
        assert_eq!(github.base, "https://api.github.com");
        assert_eq!(github.token, None);
    }

    #[test]
    fn no_proxy_names_the_hosts_reached_directly() {
        let direct =
            |url: &str, no_proxy: &str| bypasses_proxy(&Url::parse(url).unwrap(), no_proxy);
        let api = "https://api.github.com/repos";
        for no_proxy in [
            "*",
            "api.github.com",
            "github.com",
            ".github.com",
            "*.github.com",
            "acme.local, GitHub.com",
            "github.com:443",
        ] {
            assert!(direct(api, no_proxy), "{no_proxy}");
        }
        for no_proxy in ["", ",", "hub.com", "acme.local", "github.com:8080", "::1"] {
            assert!(!direct(api, no_proxy), "{no_proxy}");
        }
        for local in ["http://127.0.0.1:9", "http://localhost:9", "http://[::1]:9"] {
            assert!(direct(local, ""), "{local}");
        }
        assert!(direct("http://192.0.2.7/", "192.0.2.7"));
    }
}
