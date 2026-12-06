// Puts the Peach icon into the Windows .exe (Explorer, taskbar). Nothing to do on other systems.
fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon.ico");
    res.set("ProductName", "Peach Quantum Wallet");
    res.set("FileDescription", "Peach Quantum Wallet");
    if !cfg!(windows) {
        // Cross-compiling from Linux or macOS with mingw-w64.
        res.set_windres_path("x86_64-w64-mingw32-windres");
        res.set_ar_path("x86_64-w64-mingw32-ar");
    }
    res.compile().expect("embedding the Windows icon");
}
