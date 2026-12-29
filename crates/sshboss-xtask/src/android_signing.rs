//! Android release signing configuration (`keytool` + `keystore.properties` +
//! `build.gradle.kts` patch) and built APK verification (`aapt2` + `apksigner`
//! + embedded native `.so` inspection).

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use flate2::read::DeflateDecoder;
use regex::Regex;

use crate::android_project::application_id;

pub const JKS_MAGIC: &[u8] = b"\xfe\xed\xfe\xed";
pub const PKCS12_MAGIC_0: &[u8] = b"\x30\x82";
pub const PKCS12_MAGIC_1: &[u8] = b"\x30\x81";

pub const MARKER: &str = "// SSHBoss release signing, added by sshboss-xtask android-release-signing.";
pub const BUILD_TYPES: &str = "    buildTypes {\n";
pub const RELEASE_BUILD_TYPE: &str = "        getByName(\"release\") {\n";
pub const RELEASE_SIGNING: &str =
    "            signingConfig = signingConfigs.getByName(\"release\")\n";

pub const STOREFILE: &str = "storeFile";
pub const STOREPASSWORD: &str = "storePassword";
pub const KEYALIAS: &str = "keyAlias";
pub const KEYPASSWORD: &str = "keyPassword";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    pub encoded_keystore: String,
    pub password: String,
    pub key_password: String,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredSigning {
    pub alias: String,
    pub digest: String,
    pub keystore: PathBuf,
    pub properties: PathBuf,
    pub gradle: PathBuf,
}

pub fn credentials(environment: &BTreeMap<String, String>) -> Result<Credentials, String> {
    let mut missing = Vec::new();
    for name in ["ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD"] {
        if environment
            .get(name)
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
        {
            missing.push(name);
        }
    }
    if !missing.is_empty() {
        let verb = if missing.len() == 1 { "is" } else { "are" };
        return Err(format!(
            "Android release signing is not configured: {} {verb} empty. CI reads them from the `android-release` environment; a local release build exports them for the keystore it signs with.",
            missing.join(" and ")
        ));
    }
    let password = environment["ANDROID_KEYSTORE_PASSWORD"].clone();
    let alias = environment
        .get("ANDROID_KEY_ALIAS")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let key_password = environment
        .get("ANDROID_KEY_PASSWORD")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| password.clone());
    Ok(Credentials {
        encoded_keystore: environment["ANDROID_KEYSTORE_BASE64"].trim().to_string(),
        password,
        key_password,
        alias,
    })
}

pub fn decode_keystore(encoded: &str) -> Result<Vec<u8>, String> {
    let compact: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err("ANDROID_KEYSTORE_BASE64 is empty".to_string());
    }
    if encoded.contains("-----BEGIN") {
        return Err(
            "ANDROID_KEYSTORE_BASE64 holds a PEM block; it has to be the base64 of the .jks/.keystore file itself, not of an exported certificate"
                .to_string(),
        );
    }
    let data = BASE64
        .decode(compact.as_bytes())
        .map_err(|e| format!("ANDROID_KEYSTORE_BASE64 is not base64: {e}"))?;
    if !data.starts_with(JKS_MAGIC)
        && !data.starts_with(PKCS12_MAGIC_0)
        && !data.starts_with(PKCS12_MAGIC_1)
    {
        return Err(
            "ANDROID_KEYSTORE_BASE64 does not decode to a JKS or PKCS#12 keystore; export the keystore file itself and base64-encode it"
                .to_string(),
        );
    }
    Ok(data)
}

fn find_executable_on_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        let exe = dir.join(format!("{name}.exe"));
        if exe.is_file() {
            return Some(exe);
        }
    }
    None
}

fn run_keytool(arguments: &[&str], password: &str) -> Result<std::process::Output, String> {
    let executable = find_executable_on_path("keytool").ok_or_else(|| {
        "keytool is not on PATH; Android release signing needs a JDK (CI installs Java 25 with setup-java)"
            .to_string()
    })?;
    std::process::Command::new(executable)
        .arg("-J-Duser.language=en")
        .args(arguments)
        .env("SSHBOSS_KEYSTORE_PASSWORD", password)
        .output()
        .map_err(|e| format!("failed to run keytool: {e}"))
}

fn keytool_failure(result: &std::process::Output) -> String {
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let lines: Vec<&str> = combined
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    for &line in &lines {
        if line.starts_with("keytool error:") {
            return line.to_string();
        }
    }
    lines.first().copied().unwrap_or("no output").to_string()
}

pub fn keystore_entries(keystore: &Path, password: &str) -> Result<BTreeMap<String, String>, String> {
    let ks_str = keystore.to_string_lossy().into_owned();
    let result = run_keytool(
        &[
            "-list",
            "-v",
            "-keystore",
            &ks_str,
            "-storepass:env",
            "SSHBOSS_KEYSTORE_PASSWORD",
        ],
        password,
    )?;
    if !result.status.success() {
        return Err(format!(
            "keytool could not open {}: {} (is ANDROID_KEYSTORE_PASSWORD the password of this keystore?)",
            keystore.display(),
            keytool_failure(&result)
        ));
    }
    let alias_re = Regex::new(r"^Alias name:\s*(.+?)\s*$").unwrap();
    let entry_re = Regex::new(r"^Entry type:\s*(.+?)\s*$").unwrap();
    let mut entries = BTreeMap::new();
    let mut current_alias: Option<String> = None;
    for line in String::from_utf8_lossy(&result.stdout).lines() {
        let stripped = line.trim();
        if let Some(caps) = alias_re.captures(stripped) {
            let alias = caps[1].to_string();
            entries.entry(alias.clone()).or_default();
            current_alias = Some(alias);
            continue;
        }
        if let Some(caps) = entry_re.captures(stripped) {
            if let Some(ref alias) = current_alias {
                entries.insert(alias.clone(), caps[1].to_string());
            }
        }
    }
    Ok(entries)
}

pub fn resolve_alias(
    entries: &BTreeMap<String, String>,
    requested: Option<&str>,
) -> Result<String, String> {
    if let Some(req) = requested {
        let Some(kind) = entries.get(req) else {
            let known = if entries.is_empty() {
                "none".to_string()
            } else {
                entries.keys().cloned().collect::<Vec<_>>().join(", ")
            };
            return Err(format!(
                "ANDROID_KEY_ALIAS is {req:?}, which the keystore does not contain (it holds: {known})"
            ));
        };
        if !kind.contains("PrivateKeyEntry") {
            let desc = if kind.is_empty() {
                "of an unknown type"
            } else {
                kind.as_str()
            };
            return Err(format!(
                "the keystore entry {req:?} is {desc}, not a signing key"
            ));
        }
        return Ok(req.to_string());
    }
    let keys: Vec<String> = entries
        .iter()
        .filter(|(_, kind)| kind.contains("PrivateKeyEntry"))
        .map(|(alias, _)| alias.clone())
        .collect();
    if keys.len() == 1 {
        return Ok(keys[0].clone());
    }
    if keys.is_empty() {
        return Err("the keystore holds no private key to sign with".to_string());
    }
    Err(format!(
        "the keystore holds more than one signing key ({}); set ANDROID_KEY_ALIAS to the one to sign with",
        keys.join(", ")
    ))
}

pub fn certificate_digest(keystore: &Path, password: &str, alias: &str) -> Result<String, String> {
    let ks_str = keystore.to_string_lossy().into_owned();
    let result = run_keytool(
        &[
            "-list",
            "-v",
            "-alias",
            alias,
            "-keystore",
            &ks_str,
            "-storepass:env",
            "SSHBOSS_KEYSTORE_PASSWORD",
        ],
        password,
    )?;
    if !result.status.success() {
        return Err(format!(
            "keytool could not read the certificate of alias {alias:?}: {}",
            keytool_failure(&result)
        ));
    }
    let sha_re = Regex::new(r"^SHA256:\s*([0-9a-fA-F:]{95})$").unwrap();
    for line in String::from_utf8_lossy(&result.stdout).lines() {
        if let Some(caps) = sha_re.captures(line.trim()) {
            return Ok(caps[1].replace(':', "").to_ascii_lowercase());
        }
    }
    Err(format!(
        "keytool printed no SHA-256 fingerprint for alias {alias:?}"
    ))
}

pub fn gradle_signing_configuration(text: &str) -> Result<String, String> {
    if text.contains(MARKER) {
        if !text.contains(RELEASE_SIGNING) {
            return Err(
                "build.gradle.kts carries the release signing config but its release build type does not use it; regenerate the Android project"
                    .to_string(),
            );
        }
        return Ok(text.to_string());
    }
    if text.contains("signingConfig =") || text.contains("signingConfigs {") {
        return Err(
            "build.gradle.kts already configures signing; review it rather than layering the release keystore on top"
                .to_string(),
        );
    }
    if !text.contains("import java.util.Properties") {
        return Err(
            "build.gradle.kts no longer imports java.util.Properties; the release signing block would not compile"
                .to_string(),
        );
    }
    if text.matches(BUILD_TYPES).count() != 1 || text.matches(RELEASE_BUILD_TYPE).count() != 1 {
        return Err(
            "Unexpected Tauri Android Gradle template in build.gradle.kts; cannot add release signing"
                .to_string(),
        );
    }
    let signing_configs = format!(
        "    {MARKER}\n    // The keystore is CI's; it is decoded into this generated, ignored project.\n    signingConfigs {{\n        create(\"release\") {{\n            val keystoreProperties = Properties().apply {{\n                file(\"keystore.properties\").inputStream().use {{ load(it) }}\n            }}\n            storeFile = file(keystoreProperties.getProperty(\"storeFile\"))\n            storePassword = keystoreProperties.getProperty(\"storePassword\")\n            keyAlias = keystoreProperties.getProperty(\"keyAlias\")\n            keyPassword = keystoreProperties.getProperty(\"keyPassword\")\n        }}\n    }}\n"
    );
    let patched = text.replacen(BUILD_TYPES, &format!("{signing_configs}{BUILD_TYPES}"), 1);
    Ok(patched.replacen(
        RELEASE_BUILD_TYPE,
        &format!("{RELEASE_BUILD_TYPE}{RELEASE_SIGNING}"),
        1,
    ))
}

pub fn signing_properties(
    keystore: &Path,
    alias: &str,
    password: &str,
    key_password: &str,
) -> String {
    let esc = |s: &str| s.replace('\\', "\\\\");
    format!(
        "# Written by sshboss-xtask android-release-signing; never commit this file.\n{STOREFILE}={}\n{STOREPASSWORD}={}\n{KEYALIAS}={}\n{KEYPASSWORD}={}\n",
        esc(&keystore.to_string_lossy()),
        esc(password),
        esc(alias),
        esc(key_password),
    )
}

pub fn read_signing_properties(path: &Path) -> Option<BTreeMap<String, String>> {
    if !path.is_file() {
        return None;
    }
    let raw = crate::read_text_lf(path).ok()?;
    let mut props = BTreeMap::new();
    for line in raw.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        props.insert(k.trim().to_string(), v.trim().replace("\\\\", "\\"));
    }
    Some(props)
}

pub fn write_private(path: &Path, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    sshboss_platform::terminal::set_local_permissions(path, 0o600)
        .map_err(|e| format!("failed to set 0600 permissions on {}: {e}", path.display()))?;
    Ok(())
}

pub fn configure(
    generated: &Path,
    environment: &BTreeMap<String, String>,
) -> Result<ConfiguredSigning, String> {
    let signing = credentials(environment)?;
    let data = decode_keystore(&signing.encoded_keystore)?;
    let gradle = generated.join("app/build.gradle.kts");
    let keystore = generated.join("sshboss-release.jks");
    let properties = generated.join("app/keystore.properties");
    if !gradle.is_file() {
        return Err(format!(
            "The generated Android project is missing ({}); run `tauri android init` before configuring release signing",
            gradle.display()
        ));
    }
    let staged = keystore.with_extension("staged");
    std::fs::write(&staged, &data).map_err(|e| e.to_string())?;
    sshboss_platform::terminal::set_local_permissions(&staged, 0o600).map_err(|e| e.to_string())?;
    let inspected = (|| -> Result<(String, String), String> {
        let entries = keystore_entries(&staged, &signing.password)?;
        let alias = resolve_alias(&entries, signing.alias.as_deref())?;
        let digest = certificate_digest(&staged, &signing.password, &alias)?;
        Ok((alias, digest))
    })();
    let (alias, digest) = match inspected {
        Ok(pair) => pair,
        Err(err) => {
            let _ = std::fs::remove_file(&staged);
            return Err(err);
        }
    };
    std::fs::rename(&staged, &keystore).map_err(|e| e.to_string())?;
    sshboss_platform::terminal::set_local_permissions(&keystore, 0o600)
        .map_err(|e| e.to_string())?;
    write_private(
        &properties,
        &signing_properties(&keystore, &alias, &signing.password, &signing.key_password),
    )?;
    let gradle_raw = crate::read_text_lf(&gradle).map_err(|e| e.to_string())?;
    let patched = gradle_signing_configuration(&gradle_raw)?;
    std::fs::write(&gradle, patched).map_err(|e| e.to_string())?;
    Ok(ConfiguredSigning {
        alias,
        digest,
        keystore,
        properties,
        gradle,
    })
}

pub fn configure_from_process_env(generated: &Path) -> Result<ConfiguredSigning, String> {
    let env_map: BTreeMap<String, String> = std::env::vars().collect();
    configure(generated, &env_map)
}

// ---------------------------------------------------------------------------
// APK Verification (`verify-android-apk`)
// ---------------------------------------------------------------------------

pub fn abi_library_dir(abi: &str) -> Result<&'static str, String> {
    match abi {
        "aarch64" => Ok("arm64-v8a"),
        "armv7" => Ok("armeabi-v7a"),
        "i686" => Ok("x86"),
        "x86_64" => Ok("x86_64"),
        other => Err(format!("unsupported Android ABI: {other}")),
    }
}

pub fn signer_digest(apksigner_output: &str) -> Result<String, String> {
    let re = Regex::new(r"(?i)certificate\s+SHA-?256\s+digest:\s*([0-9a-fA-F:]{64,95})").unwrap();
    let Some(caps) = re.captures(apksigner_output) else {
        let trimmed = apksigner_output.trim();
        let tail_start = trimmed
            .char_indices()
            .rev()
            .nth(1199)
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        let tail = if trimmed.is_empty() {
            "nothing"
        } else {
            &trimmed[tail_start..]
        };
        return Err(format!(
            "apksigner verified the APK but reported no signing certificate digest, so the APK cannot be compared with the keystore. It said: {tail}"
        ));
    };
    Ok(caps[1].replace(':', "").to_ascii_lowercase())
}

pub fn is_v2_scheme_verified(apksigner_output: &str) -> bool {
    let re = Regex::new(
        r"Verified using v2 (?:APK Signature Scheme v2|scheme \(APK Signature Scheme v2\)):\s*true",
    )
    .unwrap();
    re.is_match(apksigner_output)
}

pub fn expected_release_digest_with<F>(root: &Path, mut cert_fn: F) -> Result<String, String>
where
    F: FnMut(&Path, &str, &str) -> Result<String, String>,
{
    let props_path = root.join("crates/sshboss-tauri/gen/android/app/keystore.properties");
    let Some(props) = read_signing_properties(&props_path) else {
        return Err(
            "The release APK has to be signed, but no signing configuration was found; run sshboss-xtask android-release-signing (it reads ANDROID_KEYSTORE_BASE64 and ANDROID_KEYSTORE_PASSWORD) before the build"
                .to_string(),
        );
    };
    let (Some(store), Some(pass), Some(alias)) = (
        props.get(STOREFILE),
        props.get(STOREPASSWORD),
        props.get(KEYALIAS),
    ) else {
        return Err(
            "The release APK has to be signed, but keystore.properties is incomplete; run sshboss-xtask android-release-signing before the build"
                .to_string(),
        );
    };
    cert_fn(Path::new(store), pass, alias)
}

/// Minimal PKZIP Central Directory reader supporting Stored (`0`) and Deflate (`8`) entries.
pub fn read_zip_entries(archive: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    if archive.len() < 22 {
        return Err("ZIP archive too small".to_string());
    }
    let min_eocd = archive.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    for pos in (min_eocd..=archive.len() - 22).rev() {
        if &archive[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([archive[pos + 20], archive[pos + 21]]) as usize;
            if pos + 22 + comment_len == archive.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd_pos.ok_or("ZIP End-of-Central-Directory record not found")?;
    let cd_size = u32::from_le_bytes(archive[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
    let cd_offset = u32::from_le_bytes(archive[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    if cd_offset
        .checked_add(cd_size)
        .is_none_or(|end| end > archive.len())
    {
        return Err("ZIP Central Directory out of bounds".to_string());
    }

    let mut out = BTreeMap::new();
    let mut cursor = cd_offset;
    let cd_end = cd_offset + cd_size;
    while cursor < cd_end {
        if cursor + 46 > cd_end || &archive[cursor..cursor + 4] != b"PK\x01\x02" {
            return Err("Malformed ZIP Central Directory entry".to_string());
        }
        let method = u16::from_le_bytes([archive[cursor + 10], archive[cursor + 11]]);
        let comp_size =
            u32::from_le_bytes(archive[cursor + 20..cursor + 24].try_into().unwrap()) as usize;
        let uncomp_size =
            u32::from_le_bytes(archive[cursor + 24..cursor + 28].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes([archive[cursor + 28], archive[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([archive[cursor + 30], archive[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([archive[cursor + 32], archive[cursor + 33]]) as usize;
        let local_offset =
            u32::from_le_bytes(archive[cursor + 42..cursor + 46].try_into().unwrap()) as usize;

        let name_end = cursor + 46 + name_len;
        if name_end + extra_len + comment_len > cd_end {
            return Err("ZIP Central Directory entry truncated".to_string());
        }
        let name = String::from_utf8_lossy(&archive[cursor + 46..name_end]).into_owned();
        cursor = name_end + extra_len + comment_len;

        if local_offset + 30 > archive.len()
            || &archive[local_offset..local_offset + 4] != b"PK\x03\x04"
        {
            return Err(format!("Malformed ZIP local header for {name}"));
        }
        let l_name_len =
            u16::from_le_bytes([archive[local_offset + 26], archive[local_offset + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([archive[local_offset + 28], archive[local_offset + 29]]) as usize;
        let data_start = local_offset + 30 + l_name_len + l_extra_len;
        let data_end = data_start
            .checked_add(comp_size)
            .ok_or("ZIP entry size overflow")?;
        if data_end > archive.len() {
            return Err(format!("ZIP entry {name} exceeds archive bounds"));
        }
        let raw_slice = &archive[data_start..data_end];
        let payload = match method {
            0 => raw_slice.to_vec(),
            8 => {
                let mut decoder = DeflateDecoder::new(raw_slice);
                let mut buf = Vec::with_capacity(uncomp_size);
                decoder
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("ZIP deflate failed for {name}: {e}"))?;
                buf
            }
            other => return Err(format!("Unsupported ZIP compression method {other} for {name}")),
        };
        out.insert(name, payload);
    }
    Ok(out)
}

fn find_sdk_build_tool(name: &str) -> Result<PathBuf, String> {
    let sdk = std::env::var("ANDROID_HOME").unwrap_or_default();
    if sdk.is_empty() {
        return Err(
            "ANDROID_HOME is not set; the APK is checked with the SDK's own aapt2 and apksigner (cargo xtask prepare-android-sdk installs the SDK under ANDROID_HOME)"
                .to_string(),
        );
    }
    let bt_dir = Path::new(&sdk).join("build-tools");
    let mut versions: Vec<PathBuf> = std::fs::read_dir(&bt_dir)
        .map_err(|_| format!("No {name} in {sdk}/build-tools"))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();
    for ver in versions {
        for cand in [ver.join(name), ver.join(format!("{name}.bat")), ver.join(format!("{name}.exe"))] {
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(format!("No {name} in {sdk}/build-tools"))
}

fn apk_manifest_package(apk: &Path) -> Result<String, String> {
    for tool_name in ["aapt2", "aapt"] {
        let Ok(tool) = find_sdk_build_tool(tool_name) else {
            continue;
        };
        if let Ok(out) = std::process::Command::new(&tool)
            .args(["dump", "packagename"])
            .arg(apk)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if out.status.success() && !text.trim().is_empty() {
                if let Some(last) = text.trim().lines().last() {
                    return Ok(last.trim().to_string());
                }
            }
        }
        if let Ok(out) = std::process::Command::new(&tool)
            .args(["dump", "badging"])
            .arg(apk)
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if line.starts_with("package:") {
                    if let Some(tok) = line.split_whitespace().nth(1) {
                        if let Some((_, val)) = tok.split_once('=') {
                            return Ok(val.trim_matches(['\'', '"']).to_string());
                        }
                    }
                }
            }
        }
    }
    Err("No aapt2/aapt in build-tools to read the APK package name".to_string())
}

fn apk_badging(apk: &Path) -> Result<String, String> {
    let aapt2 = find_sdk_build_tool("aapt2")?;
    let out = std::process::Command::new(aapt2)
        .args(["dump", "badging"])
        .arg(apk)
        .output()
        .map_err(|e| format!("failed to run aapt2: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "aapt2 could not read {}: {}",
            apk.file_name().unwrap_or_default().to_string_lossy(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn apk_signature(apk: &Path) -> Result<String, String> {
    let apksigner = find_sdk_build_tool("apksigner")?;
    let out = std::process::Command::new(apksigner)
        .args(["verify", "--verbose", "--print-certs"])
        .arg(apk)
        .output()
        .map_err(|e| format!("failed to run apksigner: {e}"))?;
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        let detail: Vec<&str> = report
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(4)
            .collect();
        let summary = if detail.is_empty() {
            "no output".to_string()
        } else {
            detail.join(" / ")
        };
        return Err(format!(
            "{} is not signed by a key Android would accept: {summary}",
            apk.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    Ok(report)
}

fn collect_apks(dir: &Path, build_type: &str, out: &mut Vec<PathBuf>) {
    out.extend(crate::smoke_support::walk_files_where(
        dir,
        |_| true,
        |path| {
            path.extension().and_then(|extension| extension.to_str()) == Some("apk")
                && path
                    .components()
                    .any(|component| component.as_os_str() == build_type)
        },
    ));
}

pub fn verify_built_android_apks(
    root: &Path,
    build_type: &str,
    abis: &[String],
) -> Result<(), String> {
    let mut required = Vec::new();
    for abi in abis {
        required.push(format!("lib/{}/libsshboss_tauri.so", abi_library_dir(abi)?));
    }
    let outputs = root.join("crates/sshboss-tauri/gen/android/app/build/outputs/apk");
    let mut apks = Vec::new();
    collect_apks(&outputs, build_type, &mut apks);
    apks.sort();
    if apks.is_empty() {
        return Err(format!("No {build_type} APK found in {}", outputs.display()));
    }
    let expected_digest = if build_type == "release" {
        Some(expected_release_digest_with(root, certificate_digest)?)
    } else {
        None
    };
    let expected_pkg = application_id(&root.join("crates/sshboss-tauri/tauri.conf.json"))?;

    for apk in &apks {
        println!("Inspecting {}", apk.display());
        let raw_apk = std::fs::read(apk).map_err(|e| format!("failed to read {}: {e}", apk.display()))?;
        let entries = read_zip_entries(&raw_apk)?;
        let missing: Vec<&String> = required.iter().filter(|r| !entries.contains_key(*r)).collect();
        if !missing.is_empty() {
            let so_files: Vec<&String> = entries.keys().filter(|n| n.ends_with(".so")).collect();
            println!("Missing: {missing:?}; libraries: {so_files:?}");
            continue;
        }
        if !entries.contains_key("AndroidManifest.xml") {
            return Err("APK is missing its Android manifest".to_string());
        }
        for req in &required {
            let lib = &entries[req];
            if lib.len() < 100_000 || !lib.windows(b"index.html".len()).any(|w| w == b"index.html")
            {
                return Err(format!("{req} is not a real app library with embedded UI"));
            }
        }
        let apk_name = apk.file_name().unwrap_or_default().to_string_lossy();
        let pkg = apk_manifest_package(apk)?;
        if pkg != expected_pkg {
            return Err(format!(
                "{apk_name} is built as {pkg:?}, not {expected_pkg:?}; regenerate the Android project after an identifier change"
            ));
        }
        let debuggable = apk_badging(apk)?.contains("application-debuggable");
        if build_type == "debug" && !debuggable {
            return Err(format!(
                "{apk_name} is not a debuggable build, so the emulator smoke test cannot reach its WebView DevTools endpoint; build it with --debug"
            ));
        }
        if build_type == "release" && debuggable {
            return Err(format!(
                "{apk_name} is a debuggable build; a signed release APK must not be"
            ));
        }
        let sig_out = apk_signature(apk)?;
        let digest = signer_digest(&sig_out)?;
        if let Some(ref exp_digest) = expected_digest {
            if &digest != exp_digest {
                return Err(format!(
                    "{apk_name} is signed by certificate {digest}, not by the release certificate {exp_digest} of the configured keystore; the APK was signed with some other key"
                ));
            }
            if !is_v2_scheme_verified(&sig_out) {
                let trimmed = sig_out.trim();
                let tail_start = trimmed
                    .char_indices()
                    .rev()
                    .nth(799)
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                let tail = if trimmed.is_empty() {
                    "nothing"
                } else {
                    &trimmed[tail_start..]
                };
                return Err(format!(
                    "{apk_name} is not signed with the v2 scheme; Android 7+ expects it and the app updates would not verify. apksigner said: {tail}"
                ));
            }
            println!("Signed by the release certificate {digest}");
        }
        let destination = root.join(format!("android-artifacts/sshboss-android-{build_type}.apk"));
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::copy(apk, &destination).map_err(|e| e.to_string())?;
        println!("Verified {}", destination.display());
        return Ok(());
    }

    Err(format!(
        "No {build_type} APK with these architectures was found: {}",
        abis.join(" ")
    ))
}
