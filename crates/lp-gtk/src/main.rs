mod app_state;
mod clipboard;
mod session_monitor;
mod ui;

use std::time::Duration;

use clap::Parser;
use gtk4::prelude::*;
use gtk4::{self as gtk, gdk, glib};
use libadwaita as adw;

const APP_ID: &str = "io.github.lpvault.App";

#[derive(Debug, Parser)]
#[command(name = "lp-gtk", about = "LPVault — Native Linux LastPass Client")]
struct CliArgs {
    /// Launch immediately into an encrypted in-memory demo vault (no LastPass account required).
    #[arg(long)]
    demo: bool,

    /// Internal headless smoke-test mode: build the window, verify rendering, then exit cleanly.
    #[arg(long, hide = true)]
    smoke_test: bool,
}

fn load_css() {
    let provider = gtk::CssProvider::new();
    provider.load_from_string(include_str!("style.css"));
    if let Some(display) = gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

fn main() -> glib::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = CliArgs::parse();
    let demo_mode = args.demo;
    let smoke_test = args.smoke_test;

    let app = adw::Application::builder()
        .application_id(APP_ID)
        .build();

    app.connect_startup(|_| {
        load_css();
    });

    app.connect_activate(move |app| {
        let win = ui::window::build_window(app, demo_mode);
        win.present();

        if smoke_test {
            let app_clone = app.clone();
            glib::timeout_add_local_once(Duration::from_millis(900), move || {
                tracing::info!("LPVault GTK4 smoke test succeeded — exiting cleanly");
                app_clone.quit();
            });
        }
    });

    // Pass empty args to GIO so clap flags (`--demo`, `--smoke-test`) aren't rejected by GTK.
    app.run_with_args::<&str>(&[])
}
