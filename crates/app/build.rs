//! Embeds the Magellan icon and version info into the Windows executable.

fn main() {
    println!("cargo:rerun-if-changed=assets/magellan.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/magellan.ico");
    res.set("ProductName", "Magellan");
    res.set("FileDescription", "Magellan password manager");
    res.set("LegalCopyright", "Magellan");
    // An icon is cosmetic: never fail the build over it.
    if let Err(e) = res.compile() {
        println!("cargo:warning=could not embed the exe icon: {e}");
    }
}
