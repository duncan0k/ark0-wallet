mod api;
mod app;
mod book_v2;
mod chain;
mod confirm;
mod keys;
mod keys_v2;
mod mldsa;
mod net;
mod p2mr;
mod pq2;
mod proof;
mod slhdsa;
mod sources;
pub mod selftest;
mod store;
mod tx;
mod vault;
mod wallet;

use tauri::Manager;

/// Mobile development proxies localhost and literal IP hosts, matching Tauri's is_local_network_url.
fn app_origin(dev_url: Option<&tauri::Url>, dev: bool, target_os: &str, use_https_scheme: bool) -> tauri::Url {
    if dev {
        if let Some(url) = dev_url {
            // A host with no domain is an IPv4 or IPv6 address.
            let local_network = url.domain() == Some("localhost") || (url.host().is_some() && url.domain().is_none());
            if !matches!(target_os, "android" | "ios") || !local_network {
                return url.clone();
            }
        }
    }
    let local = if matches!(target_os, "windows" | "android") {
        if use_https_scheme { "https://tauri.localhost" } else { "http://tauri.localhost" }
    } else {
        "tauri://localhost"
    };
    tauri::Url::parse(local).expect("the local app origin is a valid URL")
}

/// Compare the exact origin, including custom protocols, whose URL origins are otherwise opaque.
fn navigation_allowed(origin: &tauri::Url, url: &tauri::Url) -> bool {
    url.scheme() == origin.scheme()
        && url.host_str() == origin.host_str()
        && url.port_or_known_default() == origin.port_or_known_default()
        && url.username().is_empty()
        && url.password().is_none()
}

#[tauri::command(async)]
fn selftest() -> selftest::Report {
    selftest::run()
}

/// `--selftest [path]` on the desktop binary: run the self-test without a window, write the report to
/// path (or stdout) as JSON, and exit 0 when every check passed. Release builds on Windows have no
/// console, so there the report has to go to a file.
pub fn selftest_cli(path: Option<&str>) -> i32 {
    let report = selftest::run();
    let json = serde_json::to_string_pretty(&report).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
    match path {
        Some(p) => {
            if let Err(e) = std::fs::write(p, json + "\n") {
                eprintln!("cannot write {p}: {e}");
                return 2;
            }
        }
        None => println!("{json}"),
    }
    if report.ok {
        0
    } else {
        1
    }
}

#[cfg(target_os = "android")]
fn android_log(text: &str) {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};
    #[link(name = "log")]
    extern "C" {
        fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    }
    let tag = CString::new("PQW").expect("no NUL in the tag");
    // logcat cuts long lines at about 4 KB.
    for chunk in text.as_bytes().chunks(3000) {
        if let Ok(line) = CString::new(chunk) {
            // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.
            unsafe {
                __android_log_write(4, tag.as_ptr(), line.as_ptr());
            }
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // A private-network build: its network from its file, and its files under its own identifier
            // (tauri.privnet.conf.json), never a release wallet's.
            #[cfg(feature = "privnet")]
            {
                net::load()?;
                if app.config().identifier != net::APP_IDENTIFIER {
                    return Err(format!("a privnet build runs as {}, with tauri.privnet.conf.json", net::APP_IDENTIFIER).into());
                }
            }
            let dir = app.path().app_data_dir()?;
            match app::AppState::new(dir) {
                Ok(state) => { app.manage(state); }
                Err(std::fs::TryLockError::WouldBlock) => {
                    confirm::already_running(app.handle());
                    return Ok(());
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            }
            app::start_idle_lock(app.handle().clone());
            // Build the window here so the restrictions are installed before its first page loads.
            let config = &app.config().app.windows[0];
            let origin = app_origin(app.config().build.dev_url.as_ref(), tauri::is_dev(), std::env::consts::OS, config.use_https_scheme);
            tauri::WebviewWindowBuilder::from_config(app, config)?
                .on_navigation(move |url| navigation_allowed(&origin, url))
                .on_page_load(|window, payload| {
                    if matches!(payload.event(), tauri::webview::PageLoadEvent::Started) {
                        window.state::<app::AppState>().cancel_new_wallet();
                    }
                })
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .build()?;
            // On Android the self-test result goes to logcat as well, where the emulator test reads it.
            #[cfg(target_os = "android")]
            {
                let report = selftest::run();
                android_log(&format!("PQW_SELFTEST {}", serde_json::to_string(&report).unwrap_or_default()));
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            selftest,
            app::app_info,
            app::wallet_status,
            app::new_phrase,
            app::cancel_new_wallet,
            app::confirm_phrase,
            app::create_wallet,
            app::check_recovery,
            app::restore_wallet,
            app::bip39_words,
            app::unlock,
            app::lock,
            app::touch,
            app::reveal_recovery,
            app::change_password,
            app::delete_wallet,
            app::forget_wallet,
            app::overview,
            app::plan_send,
            app::v2_plan_send,
            app::v2_plan_move,
            app::confirm_send,
            app::pq2_new_address,
            app::pq2_scan,
            app::v2_new_address,
            app::v2_scan,
            app::v2_set_e2pq2,
            app::plan_rebuild,
            app::activity,
            app::drill_check,
            app::settings_get,
            app::settings_set,
            app::qr_svg,
            app::open_page,
        ])
        .run(tauri::generate_context!())
        .expect("error while running the application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_origin_matches_desktop_and_mobile_in_dev_and_release() {
        for (url, proxied) in [
            ("http://localhost:1420", true),
            ("http://127.0.0.1:1420", true),
            ("http://192.168.1.2:1420", true),
            ("http://[::1]:1420", true),
            ("http://[2001:db8::1]:1420", true),
            ("http://wallet-dev.example:1420", false),
            ("http://localhost.:1420", false),
            ("http://app.localhost:1420", false),
            ("file:///dev/index.html", false),
        ] {
            let dev_url = tauri::Url::parse(url).unwrap();
            for target_os in ["windows", "linux", "macos", "android", "ios"] {
                for dev in [false, true] {
                    for https in [false, true] {
                        for configured_dev_url in [None, Some(&dev_url)] {
                            let expected = if dev && configured_dev_url.is_some() && (!matches!(target_os, "android" | "ios") || !proxied) {
                                dev_url.as_str()
                            } else if matches!(target_os, "windows" | "android") {
                                if https { "https://tauri.localhost/" } else { "http://tauri.localhost/" }
                            } else {
                                "tauri://localhost"
                            };
                            assert_eq!(app_origin(configured_dev_url, dev, target_os, https), tauri::Url::parse(expected).unwrap(),
                                "{target_os}, dev={dev}, https={https}, dev_url={configured_dev_url:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn navigation_stays_on_the_exact_app_origin() {
        // Linux/macOS/iOS, Windows/Android (HTTP or HTTPS), and configured development servers.
        for root in ["tauri://localhost", "http://tauri.localhost", "https://tauri.localhost", "http://localhost:1420", "http://wallet-dev.example:1420"] {
            let origin = tauri::Url::parse(root).unwrap();
            for path in ["/", "/index.html", "/settings?tab=recovery#words"] {
                assert!(navigation_allowed(&origin, &tauri::Url::parse(&format!("{root}{path}")).unwrap()));
            }
            for other in [
                "https://example.com/", "http://tauri.localhost.evil/", "tauri://evil/",
                "tauri://localhost.evil/", "http://localhost:1421/", "http://127.0.0.1:1420/",
                "https://tauri.localhost:444/", "http://tauri.localhost:81/",
                "data:text/html,secret", "javascript:alert(1)", "about:blank", "file:///tmp/index.html",
                "blob:http://tauri.localhost/secret", "https://tauri.localhost@evil/",
            ] {
                assert!(!navigation_allowed(&origin, &tauri::Url::parse(other).unwrap()), "{root}: {other}");
            }
            for other in ["tauri://localhost", "http://tauri.localhost", "https://tauri.localhost"] {
                if other != root {
                    assert!(!navigation_allowed(&origin, &tauri::Url::parse(other).unwrap()));
                }
            }
            let mut credentials = origin.clone();
            credentials.set_username("user").unwrap();
            assert!(!navigation_allowed(&origin, &credentials));
        }
    }
}
