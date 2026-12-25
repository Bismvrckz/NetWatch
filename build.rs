use std::path::PathBuf;

use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::new_manifest;

fn main() {
    // Only embed the Windows manifest and icons when building the `netwatch` binary on Windows.
    // Using `rustc-link-arg-bin=netwatch=` ensures `cargo test` executables do not require UAC elevation.
    if std::env::var_os("CARGO_CFG_TARGET_OS").is_some_and(|os| os == "windows") {
        let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR missing"));
        let manifest_path = out_dir.join("netwatch.manifest");

        let manifest = new_manifest("NetWatch")
            .requested_execution_level(ExecutionLevel::RequireAdministrator);
        std::fs::write(&manifest_path, manifest.to_string())
            .expect("unable to write netwatch.manifest");

        println!("cargo:rustc-link-arg-bin=netwatch=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=netwatch=/MANIFESTINPUT:{}",
            manifest_path.display()
        );
        println!("cargo:rustc-link-arg-bin=netwatch=/MANIFESTUAC:NO");

        // Core and UI share one exe. Delay-load the graphics DLLs so Windows only maps them when the
        // UI process (`--ui`) first calls Direct2D/DirectWrite; the always-running core never loads them.
        // Note: WIC (`windowscodecs.dll`) is activated solely via COM `CoCreateInstance` inside `--ui`,
        // so it has no PE import entry (passing `/DELAYLOAD:windowscodecs.dll` would emit LNK4199).
        // winhttp.dll is only needed when the user turns on VirusTotal hash checks.
        for dll in ["d2d1.dll", "dwrite.dll", "winhttp.dll"] {
            println!("cargo:rustc-link-arg-bin=netwatch=/DELAYLOAD:{dll}");
        }
        println!("cargo:rustc-link-arg-bin=netwatch=delayimp.lib");
        // Load imported DLLs only from System32: the exe runs elevated, and by default a DLL planted
        // next to it (a Downloads folder, say) would win.
        println!("cargo:rustc-link-arg-bin=netwatch=/DEPENDENTLOADFLAG:0x800");

        embed_resource::compile_for(
            "assets/netwatch.rc",
            ["netwatch"], // bins to link the icons into (2nd arg; 3rd is rc macros)
            embed_resource::NONE,
        )
            .manifest_required()
            .expect("unable to embed icons");
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets");
}
