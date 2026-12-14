//! Built-in default trusted publishers to reduce alert noise for common signed desktop apps (U4b).
//!
//! Security rules (never relaxed):
//! 1. **Publisher + valid Authenticode signature only** — never matched by executable filename.
//!    `SignatureStatus::Unsigned` and `SignatureStatus::Unknown` are never trusted here.
//! 2. **Exact case-insensitive CN match** against the verified leaf signer name returned by
//!    `WinVerifyTrust` + `CertGetNameStringW(CERT_NAME_SIMPLE_DISPLAY_TYPE)` (no loose substrings).
//! 3. **LOLBins are NEVER default-trusted**, even when signed by Microsoft Corporation or
//!    Microsoft Windows — they always go through normal classifier rules.
//! 4. **User-writable temp / download folders (`%TEMP%`, `%TMP%`, `Downloads`, etc.) are NEVER
//!    default-trusted**, even when carrying a valid publisher signature.
//! 5. **User-removable & persisted**: any default entry removed in Settings is recorded in
//!    `whitelist.toml` (`disabled_default_publishers`) and stays removed across restarts.

use crate::procinfo::SignatureStatus;

/// One built-in default trusted publisher entry shown in Settings → Trusted list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultPublisher {
    /// Canonical identifier displayed in Settings and stored if disabled in `whitelist.toml`.
    pub id: &'static str,
    /// Short human-readable list of representative apps for this publisher.
    pub examples: &'static str,
    /// Exact Authenticode signer Common Names (`CERT_NAME_SIMPLE_DISPLAY_TYPE`) matched
    /// case-insensitively.
    pub signers: &'static [&'static str],
}

/// Built-in default trusted publishers.
///
/// Signer strings checked on real Windows binaries where installed:
/// - `claude.exe` / `Claude.exe` -> `Anthropic, PBC`
/// - `chrome.exe`, `Antigravity.exe`, `agy.exe`, `language_server.exe` -> `Google LLC`
/// - `Code.exe`, `msedge.exe`, `msedgewebview2.exe` -> `Microsoft Corporation`
/// - `steam.exe` -> `Valve Corp.`
/// - Note on Free Download Manager: current builds from Softdeluxe may ship unsigned (`NotSigned`);
///   those will NOT match default trust because a valid Authenticode signature is always required.
pub const DEFAULT_TRUSTED_PUBLISHERS: &[DefaultPublisher] = &[
    DefaultPublisher {
        id: "Anthropic, PBC",
        examples: "Claude",
        signers: &["Anthropic, PBC"],
    },
    DefaultPublisher {
        id: "Google LLC",
        examples: "Chrome, Antigravity",
        signers: &["Google LLC"],
    },
    DefaultPublisher {
        // Covers Microsoft user apps (VS Code, Edge, Teams, WebView2).
        // Core OS binaries signed "Microsoft Windows" are handled by `is_windows_common`,
        // and LOLBins are always explicitly excluded below regardless of signer.
        id: "Microsoft Corporation",
        examples: "VS Code, Edge, Teams",
        signers: &["Microsoft Corporation"],
    },
    DefaultPublisher {
        id: "Discord Inc.",
        examples: "Discord",
        signers: &["Discord Inc."],
    },
    DefaultPublisher {
        id: "Valve Corp.",
        examples: "Steam",
        signers: &["Valve Corp.", "Valve"],
    },
    DefaultPublisher {
        id: "Spotify AB",
        examples: "Spotify",
        signers: &["Spotify AB"],
    },
    DefaultPublisher {
        id: "Mozilla Corporation",
        examples: "Firefox",
        signers: &["Mozilla Corporation"],
    },
    DefaultPublisher {
        id: "Brave Software, Inc.",
        examples: "Brave",
        signers: &["Brave Software, Inc.", "Brave Software"],
    },
    DefaultPublisher {
        id: "JetBrains s.r.o.",
        examples: "JetBrains IDEs",
        signers: &["JetBrains s.r.o."],
    },
    DefaultPublisher {
        id: "GitHub, Inc.",
        examples: "GitHub Desktop",
        signers: &["GitHub, Inc."],
    },
    DefaultPublisher {
        id: "Docker Inc",
        examples: "Docker Desktop",
        signers: &["Docker Inc", "Docker Inc."],
    },
    DefaultPublisher {
        id: "Zoom Communications, Inc.",
        examples: "Zoom",
        signers: &["Zoom Communications, Inc.", "Zoom Video Communications, Inc."],
    },
    DefaultPublisher {
        id: "Telegram FZ-LLC",
        examples: "Telegram",
        signers: &[
            "Telegram FZ-LLC",
            "Telegram Messenger LLP",
            "Telegram Desktop",
        ],
    },
    DefaultPublisher {
        id: "Notion Labs, Inc.",
        examples: "Notion",
        signers: &["Notion Labs, Inc.", "Notion Labs, Incorporated"],
    },
    DefaultPublisher {
        id: "Slack Technologies, LLC",
        examples: "Slack",
        signers: &["Slack Technologies, LLC", "Slack Technologies, Inc."],
    },
    DefaultPublisher {
        id: "Opera Norway AS",
        examples: "Opera",
        signers: &["Opera Norway AS", "Opera Software AS"],
    },
    DefaultPublisher {
        id: "Tonec / Softdeluxe",
        examples: "IDM, Free Download Manager",
        signers: &[
            "Tonec Inc.",
            "Tonec FZE",
            "Softdeluxe LLC",
            "Softdeluxe",
            "FreeDownloadManager.ORG",
        ],
    },
];

/// Living-off-the-Land Binaries (LOLBins) that must NEVER be trusted by default even if they
/// carry a valid Microsoft or other default-trusted Authenticode signature.
pub const DEFAULT_TRUST_BLOCKED_LOLBINS: &[&str] = &[
    "powershell.exe",
    "powershell_ise.exe",
    "pwsh.exe",
    "cmd.exe",
    "conhost.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "certutil.exe",
    "certreq.exe",
    "wscript.exe",
    "cscript.exe",
    "bitsadmin.exe",
    "msiexec.exe",
    "installutil.exe",
    "regasm.exe",
    "regsvcs.exe",
    "msbuild.exe",
    "curl.exe",
    "wmic.exe",
    "forfiles.exe",
    "schtasks.exe",
    "sc.exe",
    "netsh.exe",
    "reg.exe",
    "cmstp.exe",
    "odbcconf.exe",
    "pcalua.exe",
    "hh.exe",
    "ftp.exe",
    "ssh.exe",
    "scp.exe",
    "finger.exe",
    "mavinject.exe",
    "presentationhost.exe",
    "syncappvpublishingserver.exe",
    "workfolders.exe",
    "extrac32.exe",
    "expand.exe",
    "makecab.exe",
    "replace.exe",
    "esentutl.exe",
    "diskshadow.exe",
    "vssadmin.exe",
    "wbadmin.exe",
    // Microsoft-signed admin and developer tools often used to run or fetch attacker code.
    "psexec.exe",
    "psexec64.exe",
    "procdump.exe",
    "procdump64.exe",
    "dotnet.exe",
    "csc.exe",
    "vbc.exe",
    "jsc.exe",
    "msdt.exe",
    "msxsl.exe",
    "ieexec.exe",
    "mpcmdrun.exe",
    "control.exe",
];

/// Look up a built-in default publisher by canonical `id` (case-insensitive).
pub fn find_default_publisher_by_id(id: &str) -> Option<&'static DefaultPublisher> {
    DEFAULT_TRUSTED_PUBLISHERS
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(id))
}

/// Return all currently active built-in default publishers (excluding any IDs in `disabled_ids`).
pub fn active_default_publishers(disabled_ids: &[String]) -> Vec<&'static DefaultPublisher> {
    DEFAULT_TRUSTED_PUBLISHERS
        .iter()
        .filter(|p| !disabled_ids.iter().any(|d| d.eq_ignore_ascii_case(p.id)))
        .collect()
}

/// Check whether an executable name (or the basename of its path) is a LOLBin excluded from
/// default trust. Also checks `extra_lolbins` from `rules.toml`.
pub fn is_blocked_lolbin(proc_name: &str, proc_path: Option<&str>, extra_lolbins: &[String]) -> bool {
    let matches_name = |name: &str| {
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }
        DEFAULT_TRUST_BLOCKED_LOLBINS.iter().any(|&b| b == lower)
            || extra_lolbins.iter().any(|b| b.eq_ignore_ascii_case(&lower))
    };

    if matches_name(proc_name) {
        return true;
    }
    if let Some(path) = proc_path {
        if let Some(base) = path.rsplit(['\\', '/']).next() {
            if matches_name(base) {
                return true;
            }
        }
    }
    false
}

/// Check whether `path` lies inside a user-writable temporary or download directory where even a
/// validly signed binary must not receive automatic default trust.
pub fn is_temp_or_download_path(path: &str) -> bool {
    let norm = path.trim().replace('/', "\\").to_ascii_lowercase();
    if norm.is_empty() {
        return true;
    }

    if norm.contains(r"\temp\")
        || norm.contains(r"\tmp\")
        || norm.contains(r"\downloads\")
        || norm.contains(r"\appdata\local\microsoft\windows\inetcache\")
        || norm.contains(r"\temporary internet files\")
        || norm.contains(r"\$recycle.bin\")
    {
        return true;
    }

    // Also guard against a custom `%TEMP%` or `%TMP%` folder outside `\Temp\`.
    for var in ["TEMP", "TMP"] {
        if let Ok(val) = std::env::var(var) {
            let mut prefix = val.trim().replace('/', "\\").to_ascii_lowercase();
            if !prefix.is_empty() {
                if !prefix.ends_with('\\') {
                    prefix.push('\\');
                }
                if norm.starts_with(&prefix) {
                    return true;
                }
            }
        }
    }

    false
}

/// Match a process against the active built-in default trusted publishers.
///
/// Returns `Some(publisher)` only when ALL conditions hold:
/// - `signature` is `SignatureStatus::Signed(signer)` (valid Authenticode signature),
/// - `proc_path` is known and not inside `%TEMP%`, `%TMP%`, `Downloads`, or other temp locations,
/// - neither `proc_name` nor the path basename is a blocked LOLBin,
/// - `signer` matches one of the active default publishers' exact CN strings, and
/// - that publisher has not been removed by the user (`disabled_ids`).
pub fn match_default_trusted_publisher(
    proc_name: &str,
    proc_path: Option<&str>,
    signature: &SignatureStatus,
    disabled_ids: &[String],
    extra_lolbins: &[String],
) -> Option<&'static DefaultPublisher> {
    let SignatureStatus::Signed(signer) = signature else {
        return None;
    };
    let signer_trimmed = signer.trim();
    if signer_trimmed.is_empty() {
        return None;
    }

    // Never default-trust if path is missing or inside a temp/download folder.
    let path = proc_path?;
    if is_temp_or_download_path(path) {
        return None;
    }

    // Never default-trust LOLBins, even if signed by Microsoft.
    if is_blocked_lolbin(proc_name, Some(path), extra_lolbins) {
        return None;
    }

    DEFAULT_TRUSTED_PUBLISHERS.iter().find(|pub_entry| {
        !disabled_ids
            .iter()
            .any(|d| d.eq_ignore_ascii_case(pub_entry.id))
            && pub_entry
                .signers
                .iter()
                .any(|s| s.eq_ignore_ascii_case(signer_trimmed))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_valid_signed_publisher_and_rejects_unsigned_or_spoofed() {
        let p = match_default_trusted_publisher(
            "claude.exe",
            Some(r"C:\Users\alice\.local\bin\claude.exe"),
            &SignatureStatus::Signed("Anthropic, PBC".to_string()),
            &[],
            &[],
        );
        assert_eq!(p.map(|x| x.id), Some("Anthropic, PBC"));

        // Unsigned or unknown signature is never default-trusted, even with a known app name.
        assert!(match_default_trusted_publisher(
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            &SignatureStatus::Unsigned,
            &[],
            &[],
        )
        .is_none());
        assert!(match_default_trusted_publisher(
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            &SignatureStatus::Unknown,
            &[],
            &[],
        )
        .is_none());

        // Substring spoof ("Fake Google LLC") must not match exact CN check.
        assert!(match_default_trusted_publisher(
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            &SignatureStatus::Signed("Fake Google LLC".to_string()),
            &[],
            &[],
        )
        .is_none());
    }

    #[test]
    fn lolbins_are_never_default_trusted_even_when_signed_by_microsoft() {
        for exe in [
            "powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "rundll32.exe",
            "regsvr32.exe",
            "mshta.exe",
            "certutil.exe",
            "wscript.exe",
            "cscript.exe",
            "bitsadmin.exe",
            "msiexec.exe",
            "installutil.exe",
            "regasm.exe",
            "regsvcs.exe",
            "msbuild.exe",
            "curl.exe",
            "wmic.exe",
            "forfiles.exe",
            "schtasks.exe",
            "conhost.exe",
        ] {
            let path = format!(r"C:\Windows\System32\{exe}");
            assert!(
                match_default_trusted_publisher(
                    exe,
                    Some(&path),
                    &SignatureStatus::Signed("Microsoft Corporation".to_string()),
                    &[],
                    &[],
                )
                .is_none(),
                "LOLBin {exe} must never be default-trusted"
            );
        }
    }

    #[test]
    fn temp_and_downloads_paths_are_never_default_trusted() {
        for risky in [
            r"C:\Users\alice\AppData\Local\Temp\Code.exe",
            r"C:\Windows\Temp\chrome.exe",
            r"C:\Users\alice\Downloads\DiscordSetup.exe",
            r"D:\Downloads\steam.exe",
        ] {
            assert!(
                match_default_trusted_publisher(
                    "Code.exe",
                    Some(risky),
                    &SignatureStatus::Signed("Microsoft Corporation".to_string()),
                    &[],
                    &[],
                )
                .is_none(),
                "Risky path {risky} must not be default-trusted"
            );
        }

        // Missing path must also not be default-trusted.
        assert!(match_default_trusted_publisher(
            "Code.exe",
            None,
            &SignatureStatus::Signed("Microsoft Corporation".to_string()),
            &[],
            &[],
        )
        .is_none());
    }

    #[test]
    fn disabled_publisher_is_excluded_from_match_and_active_list() {
        let disabled = vec!["Google LLC".to_string()];
        assert!(match_default_trusted_publisher(
            "chrome.exe",
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            &SignatureStatus::Signed("Google LLC".to_string()),
            &disabled,
            &[],
        )
        .is_none());

        let active = active_default_publishers(&disabled);
        assert!(!active.iter().any(|p| p.id == "Google LLC"));
        assert!(active.iter().any(|p| p.id == "Anthropic, PBC"));
    }
}
