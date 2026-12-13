use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    // Only embed the Windows manifest when building for Windows targets.
    if std::env::var_os("CARGO_CFG_TARGET_OS").is_some_and(|os| os == "windows") {
        let manifest = new_manifest("NetWatch")
            .requested_execution_level(ExecutionLevel::RequireAdministrator);
        embed_manifest(manifest).expect("unable to embed Windows manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
