//! Quit handling for "Keep results between sessions". When the setting is on,
//! the front end turns the guard on; a quit request (window close, Cmd+Q on
//! macOS, last window closed) is then held and passed to the front end as
//! the `app-quit-requested` event, so it can ask whether to clear the saved
//! results. The front end finishes with `app_quit`.

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{AppHandle, Emitter, Manager, RunEvent, Runtime, State};

/// Event the front end listens to.
pub const QUIT_EVENT: &str = "app-quit-requested";
/// Menu item id of the replacement Quit item on macOS.
pub const QUIT_MENU_ID: &str = "net3po-quit";

/// Whether a quit request is held for the front end, and whether the front
/// end already decided to quit.
#[derive(Default)]
pub struct QuitGuard {
    enabled: AtomicBool,
    quitting: AtomicBool,
}

impl QuitGuard {
    /// True when a quit request should be held and sent to the front end.
    pub fn should_hold(&self) -> bool {
        self.enabled.load(Ordering::SeqCst) && !self.quitting.load(Ordering::SeqCst)
    }
}

/// Turn the quit guard on or off.
#[tauri::command]
pub fn quit_guard_set(guard: State<'_, QuitGuard>, enabled: bool) {
    guard.enabled.store(enabled, Ordering::SeqCst);
}

/// Quit now, without asking again.
#[tauri::command]
pub fn app_quit(app: AppHandle, guard: State<'_, QuitGuard>) {
    guard.quitting.store(true, Ordering::SeqCst);
    app.exit(0);
}

/// Ask the front end, or quit when the guard is off.
pub fn request_quit<R: Runtime>(app: &AppHandle<R>) {
    let hold = app.state::<QuitGuard>().should_hold();
    if hold && app.emit(QUIT_EVENT, ()).is_ok() {
        return;
    }
    app.exit(0);
}

/// Run-loop hook: hold an exit that the user (not `app_quit`) started.
pub fn on_run_event<R: Runtime>(app: &AppHandle<R>, event: &RunEvent) {
    if let RunEvent::ExitRequested {
        code: None, api, ..
    } = event
        && app.state::<QuitGuard>().should_hold()
        && app.webview_windows().values().next().is_some()
    {
        api.prevent_exit();
        let _ = app.emit(QUIT_EVENT, ());
    }
}

/// On macOS, swap the standard Quit item (which ends the app without any
/// event the app can hold) for one that goes through `request_quit`.
#[cfg(target_os = "macos")]
pub fn install_menu<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem, MenuItemKind};

    let menu = Menu::default(app)?;
    if let Some(MenuItemKind::Submenu(app_menu)) = menu.items()?.into_iter().next() {
        let items = app_menu.items()?;
        let quit_at = items.iter().position(|i| match i {
            MenuItemKind::Predefined(p) => p.text().is_ok_and(|t| t.starts_with("Quit")),
            _ => false,
        });
        if let Some(at) = quit_at {
            let text = match &items[at] {
                MenuItemKind::Predefined(p) => p.text().unwrap_or_else(|_| "Quit".into()),
                _ => "Quit".into(),
            };
            app_menu.remove_at(at)?;
            let quit = MenuItem::with_id(app, QUIT_MENU_ID, text, true, Some("CmdOrCtrl+Q"))?;
            app_menu.insert(&quit, at)?;
        }
    }
    app.set_menu(menu)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_holds_only_when_enabled_and_not_quitting() {
        let g = QuitGuard::default();
        assert!(!g.should_hold());
        g.enabled.store(true, Ordering::SeqCst);
        assert!(g.should_hold());
        g.quitting.store(true, Ordering::SeqCst);
        assert!(!g.should_hold());
    }
}
