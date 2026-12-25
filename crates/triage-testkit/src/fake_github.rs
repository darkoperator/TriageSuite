//! A local stand-in for GitHub's release API, and synthetic release zips for
//! it to serve, so that installing tools is tested without a network.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// What the fake does wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Release assets are listed with the digest of something else.
    WrongDigest,
    /// Release assets are listed without a digest.
    NoDigest,
    /// The API refuses every request: the hourly limit is used up.
    RateLimited,
    /// The connection closes halfway through a downloaded file.
    DropMidBody,
    /// Files cannot be downloaded, although the API lists them.
    NoDownloads,
}

/// A request the fake received.
#[derive(Debug, Clone)]
pub struct Request {
    /// The start of the URL: [`FakeGithub::base_url`] or
    /// [`FakeGithub::files_url`].
    pub server: String,
    pub path: String,
    headers: BTreeMap<String, String>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Two servers on this machine: the API, and the one that files are
/// downloaded from. On GitHub too those are different hosts, which matters to
/// what a client may send to which. They run until the test process ends.
pub struct FakeGithub {
    base_url: String,
    files_url: String,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    fault: Option<Fault>,
    releases: BTreeMap<String, Release>,
    default_branches: BTreeMap<String, String>,
    /// By path on the file server.
    files: BTreeMap<String, Vec<u8>>,
    requests: Vec<Request>,
}

struct Release {
    tag: String,
    assets: Vec<String>,
}

impl FakeGithub {
    pub fn start() -> FakeGithub {
        let state = Arc::new(Mutex::new(State::default()));
        let (files, files_url) = listen();
        let (api, base_url) = listen();
        serve(files, files_url.clone(), &state, State::file);
        let redirect_to = files_url.clone();
        serve(api, base_url.clone(), &state, move |state, path| {
            state.api(path, &redirect_to)
        });
        FakeGithub {
            base_url,
            files_url,
            state,
        }
    }

    /// What `TRIAGE_TOOLS_GITHUB_API` is set to.
    pub fn base_url(&self) -> String {
        self.base_url.clone()
    }

    /// Where assets and archives are downloaded from.
    pub fn files_url(&self) -> String {
        self.files_url.clone()
    }

    /// Makes `tag` the latest release of `repo`, with `assets` (name and
    /// contents) in it.
    pub fn set_release(&self, repo: &str, tag: &str, assets: Vec<(String, Vec<u8>)>) {
        let mut state = self.state.lock().unwrap();
        let names = assets.iter().map(|(name, _)| name.clone()).collect();
        for (name, contents) in assets {
            state.files.insert(asset_path(repo, tag, &name), contents);
        }
        state.releases.insert(
            repo.to_string(),
            Release {
                tag: tag.to_string(),
                assets: names,
            },
        );
    }

    /// Gives `repo` its default branch, and `zip` as that branch's archive.
    pub fn set_archive(&self, repo: &str, branch: &str, zip: Vec<u8>) {
        let mut state = self.state.lock().unwrap();
        state.files.insert(archive_path(repo, branch), zip);
        state
            .default_branches
            .insert(repo.to_string(), branch.to_string());
    }

    pub fn set_fault(&self, fault: Option<Fault>) {
        self.state.lock().unwrap().fault = fault;
    }

    /// Every request so far, oldest first.
    pub fn requests(&self) -> Vec<Request> {
        self.state.lock().unwrap().requests.clone()
    }
}

struct Response {
    status: &'static str,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    /// Close the connection after half of the body.
    cut_short: bool,
}

impl Response {
    fn json(status: &'static str, body: &Value) -> Response {
        Response {
            status,
            headers: vec![("Content-Type", "application/json".to_string())],
            body: body.to_string().into_bytes(),
            cut_short: false,
        }
    }

    fn not_found() -> Response {
        Response::json("404 Not Found", &json!({ "message": "Not Found" }))
    }
}

impl State {
    fn api(&self, path: &str, files_url: &str) -> Response {
        if self.fault == Some(Fault::RateLimited) {
            let body = json!({ "message": "API rate limit exceeded" });
            let mut response = Response::json("403 Forbidden", &body);
            response
                .headers
                .push(("X-RateLimit-Remaining", "0".to_string()));
            return response;
        }
        let mut parts = path.trim_start_matches('/').splitn(4, '/');
        let (Some("repos"), Some(owner), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            return Response::not_found();
        };
        let repo = format!("{owner}/{name}");
        let found = match parts.next() {
            None => self
                .default_branches
                .get(&repo)
                .map(|branch| Response::json("200 OK", &json!({ "default_branch": branch }))),
            Some("releases/latest") => self
                .releases
                .get(&repo)
                .map(|release| Response::json("200 OK", &self.release(&repo, release, files_url))),
            Some(rest) => rest.strip_prefix("zipball/").map(|branch| Response {
                status: "302 Found",
                headers: vec![(
                    "Location",
                    format!("{files_url}{}", archive_path(&repo, branch)),
                )],
                body: Vec::new(),
                cut_short: false,
            }),
        };
        found.unwrap_or_else(Response::not_found)
    }

    fn release(&self, repo: &str, release: &Release, files_url: &str) -> Value {
        let assets: Vec<Value> = release
            .assets
            .iter()
            .map(|name| {
                let path = asset_path(repo, &release.tag, name);
                let contents = &self.files[&path];
                let digest = match self.fault {
                    Some(Fault::NoDigest) => Value::Null,
                    Some(Fault::WrongDigest) => json!(digest(b"something else")),
                    _ => json!(digest(contents)),
                };
                json!({
                    "name": name,
                    "size": contents.len(),
                    "digest": digest,
                    "browser_download_url": format!("{files_url}{path}"),
                })
            })
            .collect();
        json!({ "tag_name": release.tag, "assets": assets })
    }

    fn file(&self, path: &str) -> Response {
        if self.fault == Some(Fault::NoDownloads) {
            return Response::json("503 Service Unavailable", &json!({}));
        }
        let Some(contents) = self.files.get(path) else {
            return Response::not_found();
        };
        Response {
            status: "200 OK",
            headers: vec![("Content-Type", "application/octet-stream".to_string())],
            body: contents.clone(),
            cut_short: self.fault == Some(Fault::DropMidBody),
        }
    }
}

fn asset_path(repo: &str, tag: &str, name: &str) -> String {
    format!("/{repo}/releases/download/{tag}/{name}")
}

fn archive_path(repo: &str, branch: &str) -> String {
    format!("/{repo}/legacy.zip/refs/heads/{branch}")
}

/// As GitHub writes an asset's digest.
fn digest(contents: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(contents))
}

fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    (listener, url)
}

/// Answers `listener`'s connections with `answer`, each on its own thread.
fn serve(
    listener: TcpListener,
    server: String,
    state: &Arc<Mutex<State>>,
    answer: impl Fn(&State, &str) -> Response + Send + Sync + 'static,
) {
    let state = Arc::clone(state);
    let answer = Arc::new(answer);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (server, state, answer) = (server.clone(), Arc::clone(&state), Arc::clone(&answer));
            std::thread::spawn(move || {
                let Some(request) = read_request(&stream, server) else {
                    return;
                };
                let response = {
                    let mut state = state.lock().unwrap();
                    let response = answer(&state, &request.path);
                    state.requests.push(request);
                    response
                };
                // A client that hung up is the test's business, not ours.
                let _ = write_response(&stream, &response);
            });
        }
    });
}

/// `None` for anything but a complete GET.
fn read_request(stream: &TcpStream, server: String) -> Option<Request> {
    let mut lines = BufReader::new(stream).lines().map_while(Result::ok);
    let path = lines
        .next()?
        .strip_prefix("GET ")?
        .split(' ')
        .next()?
        .to_string();
    let headers = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect();
    Some(Request {
        server,
        path,
        headers,
    })
}

fn write_response(mut stream: &TcpStream, response: &Response) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.body.len()
    );
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    let sent = if response.cut_short {
        response.body.len() / 2
    } else {
        response.body.len()
    };
    stream.write_all(&response.body[..sent])
}

/// The `fake-tool` binary of this crate, built on first use: cargo does not
/// build another package's binaries for its tests.
pub fn fake_tool_path() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let output = Command::new(env!("CARGO"))
            .args(["build", "--locked", "-p", "triage-testkit"])
            .args(["--bin", "fake-tool", "--message-format=json"])
            .arg("--manifest-path")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .output()
            .expect("start cargo");
        assert!(
            output.status.success(),
            "fake-tool did not build: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|message| message["target"]["name"] == "fake-tool")
            .find_map(|message| message["executable"].as_str().map(PathBuf::from))
            .expect("cargo names the binary it built")
    })
}

/// A release zip of `tool` (`hayabusa` or `takajo`), laid out as upstream
/// lays it out. Its binary is [`fake_tool_path`], built for this machine
/// whatever `suffix` (`win-x64`, `lin-x64-musl`, ...) says.
pub fn release_zip(tool: &str, version: &str, suffix: &str) -> Vec<u8> {
    zip_of(release_entries(tool, version, suffix))
}

/// [`release_zip`], but its binary only ever exits with `code`.
pub fn failing_release_zip(tool: &str, version: &str, suffix: &str, code: u32) -> Vec<u8> {
    let mut entries = release_entries(tool, version, suffix);
    entries.push((
        "exit-code".to_string(),
        0o644,
        code.to_string().into_bytes(),
    ));
    zip_of(entries)
}

/// A file in a zip: its name, mode and contents.
type Entry = (String, u32, Vec<u8>);

fn release_entries(tool: &str, version: &str, suffix: &str) -> Vec<Entry> {
    let windows = suffix.starts_with("win-");
    let exe = if windows { ".exe" } else { "" };
    let binary = std::fs::read(fake_tool_path()).unwrap();
    let mut entries = vec![(format!("{tool}-{version}-{suffix}{exe}"), 0o755, binary)];
    let mut add = |name: &str, contents: &str| {
        entries.push((name.to_string(), 0o644, contents.as_bytes().to_vec()));
    };
    match tool {
        "hayabusa" => {
            add("config/profiles.yaml", "minimal:\n");
            add("rules/.git/HEAD", "ref: refs/heads/main\n");
            add("rules/hayabusa/example.yml", "title: Example\n");
        }
        "takajo" => {
            add("templates/index.template", "<html></html>\n");
            if windows {
                for dll in ["duckdb.dll", "pcre64.dll", "sqlite3_64.dll"] {
                    add(dll, "placeholder");
                }
            }
        }
        other => panic!("{other} is not a tool with releases"),
    }
    entries
}

fn zip_of(entries: Vec<Entry>) -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, mode, contents) in entries {
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .unix_permissions(mode);
        zip.start_file(name, options).unwrap();
        zip.write_all(&contents).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn names(zip: &[u8]) -> Vec<String> {
        let archive = zip::ZipArchive::new(Cursor::new(zip)).unwrap();
        archive.file_names().map(String::from).collect()
    }

    /// The binary of a release zip, on disk under its release name.
    fn unpack_binary(zip: &[u8], dir: &Path) -> PathBuf {
        let mut archive = zip::ZipArchive::new(Cursor::new(zip)).unwrap();
        let mut entry = archive.by_index(0).unwrap();
        let path = dir.join(entry.name());
        let mut contents = Vec::new();
        entry.read_to_end(&mut contents).unwrap();
        std::fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(entry.unix_mode().unwrap());
            std::fs::set_permissions(&path, mode).unwrap();
        }
        path
    }

    #[test]
    fn a_release_zip_holds_what_the_tool_needs_beside_it() {
        assert_eq!(
            names(&release_zip("takajo", "2.17.0", "win-x64")),
            [
                "takajo-2.17.0-win-x64.exe",
                "templates/index.template",
                "duckdb.dll",
                "pcre64.dll",
                "sqlite3_64.dll"
            ]
        );
        assert_eq!(
            names(&release_zip("takajo", "2.17.0", "lin-x64-gnu")),
            ["takajo-2.17.0-lin-x64-gnu", "templates/index.template"]
        );
        assert_eq!(
            names(&release_zip("hayabusa", "4.5.2", "mac-x64")),
            [
                "hayabusa-4.5.2-mac-x64",
                "config/profiles.yaml",
                "rules/.git/HEAD",
                "rules/hayabusa/example.yml"
            ]
        );
    }

    #[test]
    fn the_fake_tool_answers_as_the_release_it_is_named_after() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::create_dir(dir.join("rules")).unwrap();
        for (tool, version, asked, answer) in [
            (
                "hayabusa",
                "4.5.2",
                "help",
                "Hayabusa v4.5.2 - Test Release",
            ),
            ("takajo", "2.17.0", "--version", "2.17.0"),
        ] {
            let bin = unpack_binary(&release_zip(tool, version, "win-x64"), dir);
            let output = Command::new(&bin).arg(asked).output().unwrap();
            assert!(output.status.success());
            let output = String::from_utf8_lossy(&output.stdout);
            assert_eq!(output.lines().next(), Some(answer));

            let version_flag = Command::new(&bin).arg("--version").output().unwrap();
            assert_eq!(version_flag.status.success(), tool == "takajo");

            let updated = Command::new(&bin)
                .arg("update-rules")
                .current_dir(dir)
                .output()
                .unwrap();
            assert_eq!(updated.status.success(), tool == "hayabusa");
        }
        assert!(dir.join("rules/.updated").is_file());
    }
}
