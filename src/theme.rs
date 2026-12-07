//! The look of Peach Quantum Wallet: the colours of peachbitcoin.com, its Baloo 2 typeface, and the logo (the Peach
//! app icon with "QW", for Quantum Wallet, where it says "WALLET"; assets/logo.svg, rendered by examples/make_logo.rs).

use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, RichText, Stroke, TextStyle};
use std::sync::Arc;

pub const NAME: &str = "Peach Quantum Wallet";
/// The app's version, from Cargo.toml.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// peachbitcoin.com's palette (its CSS variables)
pub const PRIMARY: Color32 = Color32::from_rgb(0xF5, 0x65, 0x22); // --color-primary-main
pub const PRIMARY_DARK: Color32 = Color32::from_rgb(0xC4, 0x51, 0x04); // --color-primary-dark-1
pub const PRIMARY_DARKER: Color32 = Color32::from_rgb(0x96, 0x36, 0x00); // --color-primary-dark-2
pub const PRIMARY_MILD: Color32 = Color32::from_rgb(0xFC, 0xCC, 0xB6); // --color-primary-mild-1
pub const PRIMARY_MILD_2: Color32 = Color32::from_rgb(0xFF, 0xA1, 0x71); // --color-primary-mild-2
pub const BG: Color32 = Color32::from_rgb(0xFF, 0xFC, 0xFA); // --color-bg-light
pub const BG_PEACH: Color32 = Color32::from_rgb(0xFE, 0xED, 0xE5); // --color-bg-dark
pub const CARD: Color32 = Color32::from_rgb(0xFF, 0xF9, 0xF6);
pub const TEXT: Color32 = Color32::from_rgb(0x2B, 0x19, 0x11); // --color-neutral-100
pub const MUTED: Color32 = Color32::from_rgb(0x7D, 0x67, 0x5E); // --color-neutral-65
pub const LINE: Color32 = Color32::from_rgb(0xD4, 0xCE, 0xCB); // --color-neutral-10
pub const BLUE: Color32 = Color32::from_rgb(0x16, 0x68, 0xE3); // --color-banner-blue
// the app icon's gradient, light to dark
pub const GRADIENT: [Color32; 3] =
    [Color32::from_rgb(0xFF, 0xA2, 0x4C), Color32::from_rgb(0xFF, 0x7A, 0x50), Color32::from_rgb(0xFF, 0x4D, 0x42)];

// meanings, readable on the light background
pub const OK: Color32 = Color32::from_rgb(0x3E, 0x7C, 0x0C); // a darker shade of the site's #65A519
pub const WARN: Color32 = PRIMARY_DARK;
pub const DANGER: Color32 = Color32::from_rgb(0xC6, 0x28, 0x28);
pub const INFO: Color32 = BLUE;
pub const SECRET: Color32 = PRIMARY_DARKER;

const HEADING: &str = "baloo-extrabold";

pub fn heading_family() -> FontFamily {
    FontFamily::Name(HEADING.into())
}

/// Text in the heading face (Baloo 2 ExtraBold).
pub fn title(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).family(heading_family()).size(size).color(TEXT)
}

/// The filled button of a screen's main action.
pub fn primary(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).color(Color32::WHITE).strong().size(15.5)).fill(PRIMARY)
}

pub fn apply(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    fonts.font_data.insert("baloo".into(), Arc::new(FontData::from_static(include_bytes!("../assets/fonts/Baloo2-Medium.ttf"))));
    fonts
        .font_data
        .insert(HEADING.into(), Arc::new(FontData::from_static(include_bytes!("../assets/fonts/Baloo2-ExtraBold.ttf"))));
    // Baloo first; egui's own fonts stay behind it for the symbols it lacks.
    fonts.families.get_mut(&FontFamily::Proportional).unwrap().insert(0, "baloo".into());
    let mut heading = vec![HEADING.to_string()];
    heading.extend(fonts.families[&FontFamily::Proportional].iter().skip(1).cloned());
    fonts.families.insert(heading_family(), heading);
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(TextStyle::Heading, egui::FontId::new(26.0, heading_family()));
    style.text_styles.insert(TextStyle::Body, egui::FontId::new(15.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Button, egui::FontId::new(15.0, FontFamily::Proportional));
    style.text_styles.insert(TextStyle::Small, egui::FontId::new(12.0, FontFamily::Proportional));
    style.spacing.item_spacing = egui::vec2(9.0, 7.0);
    style.spacing.button_padding = egui::vec2(12.0, 5.0);
    style.spacing.interact_size.y = 26.0;

    let mut v = egui::Visuals::light();
    v.override_text_color = None;
    v.panel_fill = BG;
    v.window_fill = CARD;
    v.extreme_bg_color = Color32::WHITE; // text fields
    v.faint_bg_color = BG_PEACH; // striped rows
    v.code_bg_color = BG_PEACH;
    v.hyperlink_color = PRIMARY_DARK;
    v.warn_fg_color = WARN;
    v.error_fg_color = DANGER;
    v.selection.bg_fill = PRIMARY_MILD;
    v.selection.stroke = Stroke::new(1.0_f32, PRIMARY_DARKER);
    v.window_stroke = Stroke::new(1.0_f32, PRIMARY_MILD);
    let r = egui::CornerRadius::same(10);
    v.window_corner_radius = r;
    v.menu_corner_radius = r;
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = CARD;
    w.noninteractive.weak_bg_fill = CARD;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, PRIMARY_MILD);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.inactive.bg_fill = BG_PEACH;
    w.inactive.weak_bg_fill = BG_PEACH;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, PRIMARY_MILD);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    w.hovered.bg_fill = PRIMARY_MILD;
    w.hovered.weak_bg_fill = PRIMARY_MILD;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, PRIMARY_MILD_2);
    w.hovered.fg_stroke = Stroke::new(1.5_f32, TEXT);
    w.active.bg_fill = PRIMARY_MILD_2;
    w.active.weak_bg_fill = PRIMARY_MILD_2;
    w.active.bg_stroke = Stroke::new(1.0_f32, PRIMARY);
    w.active.fg_stroke = Stroke::new(1.5_f32, TEXT);
    w.open = w.hovered;
    for s in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
        s.corner_radius = egui::CornerRadius::same(8);
    }
    style.visuals = v;
    ctx.set_style(style);
}

const LOGO_512: &[u8] = include_bytes!("../assets/logo-512.png");
const LOGO_128: &[u8] = include_bytes!("../assets/logo-128.png");

fn decode(png: &[u8]) -> (u32, u32, Vec<u8>) {
    let img = image::load_from_memory_with_format(png, image::ImageFormat::Png).expect("an embedded PNG").into_rgba8();
    let (w, h) = img.dimensions();
    (w, h, img.into_raw())
}

/// The window and dock icon. On macOS with Apple's margin around the rounded square, as every dock icon has.
pub fn icon() -> egui::IconData {
    #[cfg(target_os = "macos")]
    let png: &[u8] = include_bytes!("../assets/icon-macos-1024.png");
    #[cfg(not(target_os = "macos"))]
    let png: &[u8] = LOGO_512;
    let (width, height, rgba) = decode(png);
    egui::IconData { rgba, width, height }
}

/// The logo as textures: (large, small).
pub struct Logo {
    pub large: egui::TextureHandle,
    pub small: egui::TextureHandle,
}

impl Logo {
    pub fn load(ctx: &egui::Context) -> Logo {
        let tex = |name: &str, png: &[u8]| {
            let (w, h, rgba) = decode(png);
            let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
            ctx.load_texture(name, img, egui::TextureOptions::LINEAR)
        };
        Logo { large: tex("logo-512", LOGO_512), small: tex("logo-128", LOGO_128) }
    }
}
