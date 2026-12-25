//! Optional executable reputation check: SHA-256 of the exe, then Windows Defender (local) or
//! VirusTotal (sends only the hash, needs the user's API key).
//!
//! Runs on its own thread so a slow scan or HTTP call never stalls capture. The aggregator
//! sends jobs and polls results with `try_recv`; this thread holds no `ConnEvent` sender, so
//! it can never keep the aggregator alive at shutdown (that bug once kept tray Exit hanging).

use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::HashProvider;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashVerdict {
    /// Flagged: `engines` detections (VirusTotal) or 1 for a Defender threat.
    Malicious { engines: u32, source: String },
    /// Checked and nothing found. Only VirusTotal clean lowers the score; Defender "no threat"
    /// is weak evidence (it only knows already-catalogued malware).
    Clean { source: String },
    /// The provider does not know this hash.
    Unknown,
    /// The check did not work (no internet, bad API key, Defender off); tried again later.
    Failed(String),
}

/// Size and modification time: a verdict only counts for the exact file that was checked.
pub type FileStamp = Option<(u64, std::time::SystemTime)>;

pub fn file_stamp(path: &str) -> FileStamp {
    let m = std::fs::metadata(path).ok()?;
    Some((m.len(), m.modified().ok()?))
}

/// Wait before a failed check is tried again.
const RETRY_AFTER: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct CheckedFile {
    pub verdict: HashVerdict,
    pub stamp: FileStamp,
    pub at: Instant,
}

impl CheckedFile {
    pub fn is_current(&self, stamp: FileStamp) -> bool {
        self.stamp == stamp
            && !(matches!(self.verdict, HashVerdict::Failed(_)) && self.at.elapsed() >= RETRY_AFTER)
    }
}

pub struct HashJob {
    pub path: String,
    pub provider: HashProvider,
    pub vt_api_key: String,
}

pub struct HashResult {
    pub path_lower: String,
    pub sha256: Option<String>,
    pub stamp: FileStamp,
    pub verdict: HashVerdict,
}

pub struct HashWorker {
    jobs: Option<Sender<HashJob>>,
    results: Receiver<HashResult>,
    handle: Option<JoinHandle<()>>,
}

/// VirusTotal free tier allows 4 lookups per minute.
const VT_MIN_GAP: Duration = Duration::from_secs(16);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

impl HashWorker {
    pub fn spawn() -> Self {
        let (job_tx, job_rx) = channel::<HashJob>();
        let (res_tx, res_rx) = channel::<HashResult>();
        let handle = std::thread::Builder::new()
            .name("hashcheck".into())
            .spawn(move || worker_loop(job_rx, res_tx))
            .ok();
        Self {
            jobs: Some(job_tx),
            results: res_rx,
            handle,
        }
    }

    pub fn submit(&self, job: HashJob) {
        if let Some(tx) = &self.jobs {
            let _ = tx.send(job);
        }
    }

    pub fn try_result(&self) -> Option<HashResult> {
        self.results.try_recv().ok()
    }
}

impl Drop for HashWorker {
    fn drop(&mut self) {
        // Closing the job channel ends the worker loop. Do not join: an in-flight Defender scan
        // or HTTP call could take seconds and must not delay exit.
        self.jobs.take();
        drop(self.handle.take());
    }
}

fn failed(err: anyhow::Error) -> HashVerdict {
    HashVerdict::Failed(format!("{err:#}"))
}

fn worker_loop(jobs: Receiver<HashJob>, results: Sender<HashResult>) {
    let mut by_sha: HashMap<(String, HashProvider), HashVerdict> = HashMap::new();
    let mut last_vt: Option<Instant> = None;
    for job in jobs {
        let path_lower = job.path.to_ascii_lowercase();
        // Taken before hashing: a file replaced meanwhile no longer matches and is checked again.
        let stamp = file_stamp(&job.path);
        let sha = match sha256_file(&job.path) {
            Ok(s) => s,
            Err(err) => {
                let verdict = HashVerdict::Failed(format!("{err:#}"));
                let _ = results.send(HashResult { path_lower, sha256: None, stamp, verdict });
                continue;
            }
        };
        let verdict = if let Some(v) = by_sha.get(&(sha.clone(), job.provider)) {
            v.clone()
        } else {
            let v = match job.provider {
                HashProvider::Off => HashVerdict::Unknown,
                HashProvider::Defender => defender_scan(&job.path).unwrap_or_else(failed),
                HashProvider::VirusTotal => {
                    if let Some(t) = last_vt {
                        let since = t.elapsed();
                        if since < VT_MIN_GAP {
                            std::thread::sleep(VT_MIN_GAP - since);
                        }
                    }
                    last_vt = Some(Instant::now());
                    virustotal_lookup(&sha, &job.vt_api_key).unwrap_or_else(failed)
                }
            };
            if !matches!(v, HashVerdict::Failed(_)) {
                by_sha.insert((sha.clone(), job.provider), v.clone());
            }
            v
        };
        if results
            .send(HashResult { path_lower, sha256: Some(sha), stamp, verdict })
            .is_err()
        {
            break;
        }
    }
}

/// Streaming SHA-256 with Windows CNG (no extra crate; large exes are never loaded whole).
pub fn sha256_file(path: &str) -> Result<String> {
    use std::io::Read;
    use windows::Win32::Security::Cryptography::{
        BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash, BCryptDestroyHash,
        BCryptFinishHash, BCryptHashData,
    };

    let mut file = std::fs::File::open(path).with_context(|| format!("open {path}"))?;
    let mut h = BCRYPT_HASH_HANDLE::default();
    unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut h, None, None, 0) }
        .ok()
        .context("BCryptCreateHash")?;
    let mut buf = vec![0u8; 256 * 1024];
    let result = (|| -> Result<String> {
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            unsafe { BCryptHashData(h, &buf[..n], 0) }.ok().context("BCryptHashData")?;
        }
        let mut out = [0u8; 32];
        unsafe { BCryptFinishHash(h, &mut out, 0) }.ok().context("BCryptFinishHash")?;
        Ok(out.iter().map(|b| format!("{b:02x}")).collect())
    })();
    unsafe {
        let _ = BCryptDestroyHash(h);
    }
    result
}

/// Newest `MpCmdRun.exe` (the platform folder is updated by Defender; Program Files is the fallback).
fn mpcmdrun_path() -> Option<PathBuf> {
    let platform = PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Platform");
    let newest = std::fs::read_dir(&platform)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path().join("MpCmdRun.exe"))
        .filter(|p| p.exists())
        .max();
    newest.or_else(|| {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let p = PathBuf::from(pf).join(r"Windows Defender\MpCmdRun.exe");
        p.exists().then_some(p)
    })
}

/// Custom Defender scan of one file, no remediation (NetWatch never deletes on its own).
/// MpCmdRun exit codes: 0 = no threat, 2 = threat found or the scan itself failed.
fn defender_scan(path: &str) -> Result<HashVerdict> {
    let exe = mpcmdrun_path().context("MpCmdRun.exe not found")?;
    let out = Command::new(exe)
        .args(["-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("run MpCmdRun")?;
    parse_defender(out.status.code(), &String::from_utf8_lossy(&out.stdout))
}

/// Exit code 2 alone is not proof: with Defender off (another antivirus installed) MpCmdRun also
/// returns 2, but prints the error code of the failure.
fn parse_defender(code: Option<i32>, stdout: &str) -> Result<HashVerdict> {
    match code {
        Some(0) => Ok(HashVerdict::Clean { source: "Defender".into() }),
        Some(2) if !stdout.to_ascii_lowercase().contains("hr = 0x") => {
            Ok(HashVerdict::Malicious { engines: 1, source: "Defender".into() })
        }
        _ => bail!("Defender scan failed (exit code {code:?})"),
    }
}

/// `GET /api/v3/files/{sha256}`: 404 = never seen (Unknown), else read `last_analysis_stats`.
fn virustotal_lookup(sha: &str, api_key: &str) -> Result<HashVerdict> {
    if api_key.trim().is_empty() {
        bail!("no VirusTotal API key");
    }
    let (status, body) = https_get(
        "www.virustotal.com",
        &format!("/api/v3/files/{sha}"),
        &format!("x-apikey: {}\r\n", api_key.trim()),
    )?;
    if status == 404 {
        return Ok(HashVerdict::Unknown);
    }
    if status == 401 || status == 403 {
        bail!("VirusTotal rejected the API key (HTTP {status})");
    }
    if status != 200 {
        bail!("VirusTotal HTTP {status}");
    }
    parse_vt_response(&body)
}

pub fn parse_vt_response(body: &[u8]) -> Result<HashVerdict> {
    let v: serde_json::Value = serde_json::from_slice(body).context("VirusTotal JSON")?;
    let stats = &v["data"]["attributes"]["last_analysis_stats"];
    let malicious = stats["malicious"].as_u64().unwrap_or(0) as u32;
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0) as u32;
    let harmless = stats["harmless"].as_u64().unwrap_or(0) + stats["undetected"].as_u64().unwrap_or(0);
    // Two or more engines: a single engine hit is often a false positive.
    Ok(if malicious >= 2 {
        HashVerdict::Malicious { engines: malicious, source: "VirusTotal".into() }
    } else if malicious + suspicious == 0 && harmless >= 10 {
        HashVerdict::Clean { source: "VirusTotal".into() }
    } else {
        HashVerdict::Unknown
    })
}

/// Minimal HTTPS GET with WinHTTP (system proxy settings, TLS by Windows).
fn https_get(host: &str, path: &str, headers: &str) -> Result<(u32, Vec<u8>)> {
    use std::ffi::c_void;
    use windows::Win32::Networking::WinHttp::*;
    use windows::core::{HSTRING, PCWSTR};

    struct H(*mut c_void);
    impl Drop for H {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    unsafe {
        let session = H(WinHttpOpen(
            &HSTRING::from("NetWatch"),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        ));
        if session.0.is_null() {
            bail!("WinHttpOpen failed");
        }
        let _ = WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 15_000);
        let connect = H(WinHttpConnect(session.0, &HSTRING::from(host), INTERNET_DEFAULT_HTTPS_PORT, 0));
        if connect.0.is_null() {
            bail!("WinHttpConnect failed");
        }
        let request = H(WinHttpOpenRequest(
            connect.0,
            &HSTRING::from("GET"),
            &HSTRING::from(path),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            bail!("WinHttpOpenRequest failed");
        }
        let hdr: Vec<u16> = headers.encode_utf16().collect();
        WinHttpSendRequest(request.0, Some(&hdr), None, 0, 0, 0).context("WinHttpSendRequest")?;
        WinHttpReceiveResponse(request.0, std::ptr::null_mut()).context("WinHttpReceiveResponse")?;

        let mut status: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut u32 as *mut c_void),
            &mut len,
            std::ptr::null_mut(),
        )
        .context("WinHttpQueryHeaders")?;

        let mut body = Vec::new();
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let mut read: u32 = 0;
            WinHttpReadData(request.0, chunk.as_mut_ptr() as *mut c_void, chunk.len() as u32, &mut read)
                .context("WinHttpReadData")?;
            if read == 0 || body.len() > 4 * 1024 * 1024 {
                break;
            }
            body.extend_from_slice(&chunk[..read as usize]);
        }
        Ok((status, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        let dir = std::env::temp_dir().join("netwatch_sha_test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("abc.txt");
        std::fs::write(&p, b"abc").unwrap();
        assert_eq!(
            sha256_file(&p.to_string_lossy()).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn defender_failure_is_not_a_threat() {
        assert!(matches!(parse_defender(Some(0), "").unwrap(), HashVerdict::Clean { .. }));
        assert!(matches!(parse_defender(Some(2), "found 1 threats").unwrap(), HashVerdict::Malicious { .. }));
        assert!(parse_defender(Some(2), "CmdTool: Failed with hr = 0x800106ba.").is_err());
        assert!(parse_defender(None, "").is_err());
    }

    #[test]
    fn vt_response_needs_two_engines_for_malicious() {
        let mal = br#"{"data":{"attributes":{"last_analysis_stats":{"malicious":5,"suspicious":0,"harmless":0,"undetected":60}}}}"#;
        assert!(matches!(parse_vt_response(mal).unwrap(), HashVerdict::Malicious { engines: 5, .. }));
        let one = br#"{"data":{"attributes":{"last_analysis_stats":{"malicious":1,"suspicious":0,"harmless":0,"undetected":60}}}}"#;
        assert_eq!(parse_vt_response(one).unwrap(), HashVerdict::Unknown);
        let clean = br#"{"data":{"attributes":{"last_analysis_stats":{"malicious":0,"suspicious":0,"harmless":2,"undetected":66}}}}"#;
        assert!(matches!(parse_vt_response(clean).unwrap(), HashVerdict::Clean { .. }));
    }
}
