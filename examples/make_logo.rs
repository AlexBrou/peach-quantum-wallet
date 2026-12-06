//! Renders assets/logo.svg (with the Baloo 2 font of assets/fonts) to the PNGs the app embeds:
//! assets/logo-512.png (the window icon, the unlock screen), assets/logo-128.png (the header) and
//! assets/icon-macos-1024.png (the dock icon on macOS, with Apple's margin).
//!
//!     cargo run --release --example make_logo
use resvg::{tiny_skia, usvg};

fn main() {
    let dir = env!("CARGO_MANIFEST_DIR");
    let mut opt = usvg::Options::default();
    for f in ["Baloo2-Medium.ttf", "Baloo2-ExtraBold.ttf"] {
        opt.fontdb_mut().load_font_file(format!("{dir}/assets/fonts/{f}")).unwrap();
    }
    // Optional: another SVG, and where to write its PNGs instead of assets/ (to try variants).
    let src = std::env::args().nth(1).unwrap_or(format!("{dir}/assets/logo.svg"));
    let out_dir = std::env::args().nth(2).unwrap_or(format!("{dir}/assets"));
    let svg = std::fs::read(&src).unwrap();
    let tree = usvg::Tree::from_data(&svg, &opt).unwrap();
    // An unknown or unquoted family ("Baloo 2" must be quoted in CSS) drops the text silently.
    assert!(count(tree.root()) > 0, "no text was rendered");
    for size in [512u32, 128] {
        let mut pix = tiny_skia::Pixmap::new(size, size).unwrap();
        let s = size as f32 / tree.size().width();
        resvg::render(&tree, tiny_skia::Transform::from_scale(s, s), &mut pix.as_mut());
        let out = format!("{out_dir}/logo-{size}.png");
        pix.save_png(&out).unwrap();
        println!("{out}");
    }
    // The macOS dock icon: Apple's grid puts the rounded square at 824 of 1024 pixels, centred, so it lines up
    // with other apps' icons instead of looking larger.
    let size = 1024u32;
    let mut pix = tiny_skia::Pixmap::new(size, size).unwrap();
    let s = 824.0 / tree.size().width();
    resvg::render(&tree, tiny_skia::Transform::from_scale(s, s).post_translate(100.0, 100.0), &mut pix.as_mut());
    let out = format!("{out_dir}/icon-macos-1024.png");
    pix.save_png(&out).unwrap();
    println!("{out}");
}

fn count(g: &usvg::Group) -> usize {
    g.children()
        .iter()
        .map(|n| match n {
            usvg::Node::Group(g) => count(g),
            usvg::Node::Text(_) => 1,
            _ => 0,
        })
        .sum()
}
