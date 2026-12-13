fn main() {
    // `tauri-build` watches `tauri.conf.json` and stops Cargo's default crate
    // scan, but neither `tauri-build` nor `tauri-winres` emits `rerun-if-changed`
    // for the icon files themselves. Track every desktop icon input explicitly so
    // replacing `icons/icon.ico` or `logo/sshboss-mark.png` always recompiles the
    // Windows PE icon resource (`resource.lib`) and `tauri::generate_context!()`.
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=icons/icon.png");
    println!("cargo:rerun-if-changed=icons/128x128.png");
    println!("cargo:rerun-if-changed=icons/48x48.png");
    println!("cargo:rerun-if-changed=icons/32x32.png");
    println!("cargo:rerun-if-changed=icons/24x24.png");
    println!("cargo:rerun-if-changed=icons/16x16.png");
    println!("cargo:rerun-if-changed=icons/icon.ico");
    println!("cargo:rerun-if-changed=../../debian/sshboss.png");
    println!("cargo:rerun-if-changed=../../logo/sshboss-mark.png");
    #[cfg(feature = "native-shell")]
    tauri_build::build();
}
