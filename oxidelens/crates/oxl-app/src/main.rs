// No console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use oxl_app::bridge::BridgeConfig;
use oxl_app::events::TauriSink;
use oxl_app::processing::locate;
use oxl_app::state::{close_within, AppState, EXIT_CLOSE_LIMIT};
use std::sync::Arc;
use tauri::Manager;

fn main() {
    let builder = tauri::Builder::default();
    // Debug builds only: lets an agent drive the window through the Tauri MCP
    // server, over a WebSocket on the loopback interface.
    #[cfg(debug_assertions)]
    let builder = builder.plugin(
        tauri_plugin_mcp_bridge::Builder::new()
            .bind_address("127.0.0.1")
            .build(),
    );
    builder
        .plugin(tauri_plugin_dialog::init())
        // The opener (ruling P16): used from Rust only, by `processing_open`,
        // which resolves the path itself. The window holds no `opener:*`
        // permission, and the plugin injects no script that would send a
        // clicked link to the browser.
        .plugin(
            tauri_plugin_opener::Builder::new()
                .open_js_links_on_click(false)
                .build(),
        )
        .setup(|app| {
            let dir = app.path().app_config_dir()?;
            let events = Arc::new(TauriSink(app.handle().clone()));
            let state = AppState::with_settings_dir(&dir, events);
            // The agent bridge, from the per-user discovery directory; with
            // none (its variable unset), the app serves no bridge and the CLI
            // opens the case itself.
            if let Some(bridge_dir) = oxl_cli::bridge::discovery_dir() {
                state.serve_bridge(BridgeConfig::new(bridge_dir));
            }
            // With no TriageSuite saved in the settings, the installed one.
            state.processing().locate_with(Arc::new(locate::installed));
            // A quit the analyst confirmed while the processing queue worked
            // exits once the run has ended (`processing_quit_confirmed`).
            let handle = app.handle().clone();
            state.processing().on_quit(Box::new(move || handle.exit(0)));
            app.manage(state);
            Ok(())
        })
        // Closing the window while the processing queue works is held back
        // and the window asked first (rulings P13, PF5); on confirm it calls
        // `processing_quit_confirmed`, which cancels the run and exits.
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if let Some(state) = window.try_state::<AppState>() {
                    if state.processing().is_running() {
                        api.prevent_close();
                        state.processing().ask_quit();
                    }
                }
            }
        })
        .invoke_handler(oxl_app::invoke_handler())
        .build(tauri::generate_context!())
        .expect("the OxideLens window could not be built")
        .run(|app, event| {
            // An exit the platform asks for (the app menu's Quit) while the
            // queue works is asked about too, while a window is left to ask
            // in; the app's own exit, which a confirmed quit makes, carries a
            // code and goes ahead.
            if let tauri::RunEvent::ExitRequested {
                code: None, api, ..
            } = &event
            {
                if let Some(state) = app.try_state::<AppState>() {
                    if state.processing().is_running() && !app.webview_windows().is_empty() {
                        api.prevent_exit();
                        state.processing().ask_quit();
                    }
                }
            }
            // Quitting closes the case (its queries interrupted, its readers
            // then its writer dropped) off the event loop's thread, and waits
            // for that at most EXIT_CLOSE_LIMIT: a reader held by work no
            // interrupt reaches must not hold up the exit.
            if let tauri::RunEvent::Exit = event {
                let app = app.clone();
                close_within(
                    move || {
                        if let Some(state) = app.try_state::<AppState>() {
                            let _ = state.close();
                        }
                    },
                    EXIT_CLOSE_LIMIT,
                );
            }
        });
}
