//! Single-owner, deadlock-free keyboard & focus handling.
//! INVARIANT: Never call ANY `ctx.*` method inside `ctx.input` or `ctx.input_mut`.

use eframe::egui::{self, Event, Key, Modifiers, TextEdit};

use crate::app::{BOOKMARK_INPUT_ID, Lens, SEARCH_INPUT_ID, UiAction, ZenFindApp};
use crate::view_modals::{PALETTE_INPUT_ID, build_palette_entries};

pub fn handle_shortcuts(app: &mut ZenFindApp, ctx: &egui::Context) {
    // 1. Read all Context/Memory state BEFORE touching `ctx.input_mut`.
    let focused_id = ctx.memory(|m| m.focused());
    let any_popup_open = egui::Popup::is_any_open(ctx);
    let search_id = egui::Id::unique(SEARCH_INPUT_ID);
    let palette_id = egui::Id::unique(PALETTE_INPUT_ID);
    let bookmark_id = egui::Id::unique(BOOKMARK_INPUT_ID);

    let search_has_focus = focused_id == Some(search_id);
    let palette_has_focus = focused_id == Some(palette_id);
    let bookmark_has_focus = focused_id == Some(bookmark_id);
    let auxiliary_input_focused = app.content_input_focused || bookmark_has_focus;

    let search_state = TextEdit::load_state(ctx, search_id);
    let search_has_selection = search_state
        .as_ref()
        .and_then(|s| s.cursor.char_range())
        .is_some_and(|r| r.primary != r.secondary);
    let search_caret_at_start = search_state
        .as_ref()
        .and_then(|s| s.cursor.char_range())
        .is_none_or(|r| {
            r.primary.index == egui::text::CharIndex(0)
                && r.secondary.index == egui::text::CharIndex(0)
        });

    let palette_len = if app.show_palette {
        build_palette_entries(app).len()
    } else {
        0
    };
    let storage_subdir_count = app
        .storage_stats
        .as_ref()
        .map_or(0, |s| s.top_subdirs.len());

    let mut want_close_window = false;
    let mut want_close_popups = false;
    let mut focus_search_immediately = false;
    let mut pending_action: Option<UiAction> = None;
    let mut dispatch_query = false;
    let mut run_palette_index: Option<usize> = None;
    let mut saw_user_activity = false;

    ctx.input_mut(|i| {
        if !i.events.is_empty() {
            saw_user_activity = true;
        }

        // Quit: ONLY `Ctrl+Q` (`M23` — never `Ctrl+W`, which deletes a word in text inputs!).
        if consume_once(i, Modifiers::CTRL, Key::Q) {
            want_close_window = true;
            return;
        }

        // Inline Trash Confirmation:
        // - `Escape` cancels (`Keep`)
        // - Typing printable search text cancels Trash (`Keep`), focuses search box, and keeps typed text!
        if app.pending_trash.is_some() {
            if consume_once(i, Modifiers::NONE, Key::Escape) {
                app.pending_trash = None;
                focus_search_immediately = true;
                return;
            }
            let typed_printable = i.events.iter().any(|ev| {
                matches!(ev, Event::Text(s) if s.chars().any(|c| !c.is_control()))
                    || matches!(ev, Event::Paste(s) if !s.is_empty())
            });
            if typed_printable {
                app.pending_trash = None;
                focus_search_immediately = true;
                // Fall through so the typed characters land in the search box on this exact frame!
            } else {
                return;
            }
        }

        // Command Palette (`Ctrl+K`) open/close & navigation.
        if consume_once(i, Modifiers::CTRL, Key::K) {
            if app.show_palette {
                app.close_palette_and_refocus();
            } else {
                app.show_help_modal = false;
                app.open_palette();
            }
            return;
        }
        if app.show_palette {
            if consume_once(i, Modifiers::NONE, Key::Escape) {
                app.close_palette_and_refocus();
                return;
            }
            if consume_repeatable(i, Modifiers::NONE, Key::ArrowDown) && palette_len > 0 {
                app.palette_cursor = (app.palette_cursor + 1).min(palette_len - 1);
                app.palette_scroll_to_cursor = true;
                return;
            }
            if consume_repeatable(i, Modifiers::NONE, Key::ArrowUp) && palette_len > 0 {
                app.palette_cursor = app.palette_cursor.saturating_sub(1);
                app.palette_scroll_to_cursor = true;
                return;
            }
            if consume_once(i, Modifiers::NONE, Key::Enter) && palette_len > 0 {
                run_palette_index = Some(app.palette_cursor.min(palette_len - 1));
                return;
            }
            if !palette_has_focus {
                app.focus_palette_input = true;
            }
            return;
        }

        // Search Reference Modal (`F1`) — swallow ALL background editing keys.
        if consume_once(i, Modifiers::NONE, Key::F1) {
            if app.show_help_modal {
                app.close_help_and_refocus();
            } else {
                app.show_help_modal = true;
            }
            return;
        }
        if app.show_help_modal {
            if consume_once(i, Modifiers::NONE, Key::Escape) {
                app.close_help_and_refocus();
            }
            strip_all_editing_events(i);
            return;
        }

        // Layered `Escape`: popup -> content bar -> query -> scope chip.
        if consume_once(i, Modifiers::NONE, Key::Escape) {
            if any_popup_open {
                want_close_popups = true;
                app.focus_search_box = true;
            } else if app.show_content_bar {
                app.close_content_bar();
            } else if !app.query.is_empty() {
                app.push_history();
                app.query.clear();
                app.history_pos = None;
                app.focus_search_box = true;
                dispatch_query = true;
            } else if app.scope_dir.is_some() {
                app.scope_dir = None;
                app.focus_search_box = true;
                dispatch_query = true;
            }
            return;
        }

        // When a popup menu (`Match`, `View`, `Bookmarks`, `Scope`, context menu) is open,
        // NEVER let keys steal focus or trigger background table navigation/deletion!
        if any_popup_open {
            if consume_once(i, Modifiers::CTRL, Key::D) {
                want_close_popups = true;
                pending_action = Some(UiAction::ToggleBookmarkCurrent);
            }
            return;
        }

        // Backspace at caret 0 on an empty search box:
        // - In `Storage`, steps up to parent folder.
        // - Otherwise removes the Scope chip (`Section 4.4`).
        if search_has_focus
            && app.query.is_empty()
            && search_caret_at_start
            && consume_once(i, Modifiers::NONE, Key::Backspace)
        {
            if app.lens == Lens::Storage {
                pending_action = app.storage_step_up_action();
                return;
            } else if app.scope_dir.is_some() {
                app.scope_dir = None;
                dispatch_query = true;
                return;
            }
        }

        // Global shortcuts (always consumed so `TextEdit` never misinterprets `Ctrl+U` etc. `H6`).
        if consume_once(i, Modifiers::NONE, Key::F5) {
            pending_action = Some(UiAction::TriggerReindex);
        }
        if consume_once(i, Modifiers::CTRL, Key::L) || consume_once(i, Modifiers::CTRL, Key::F) {
            app.list_active = false;
            app.focus_search_box = true;
            app.select_all_search = true;
        }
        if consume_once(i, Modifiers::CTRL, Key::G) {
            pending_action = Some(UiAction::ToggleContentBar);
        }
        if consume_once(i, Modifiers::CTRL, Key::E) {
            pending_action = Some(UiAction::ExportCsv);
        }
        if consume_once(i, Modifiers::CTRL, Key::D) {
            pending_action = Some(UiAction::ToggleBookmarkCurrent);
        }
        if consume_once(i, Modifiers::ALT, Key::P) {
            pending_action = Some(UiAction::TogglePreview);
        }
        if consume_once(i, Modifiers::ALT, Key::Num1) {
            pending_action = Some(UiAction::SetLens(Lens::Files));
        }
        if consume_once(i, Modifiers::ALT, Key::Num2) {
            pending_action = Some(UiAction::SetLens(Lens::Storage));
        }
        if consume_once(i, Modifiers::ALT, Key::Num3) {
            pending_action = Some(UiAction::SetLens(Lens::Recent));
        }
        if consume_once(i, Modifiers::ALT, Key::Num4) {
            pending_action = Some(UiAction::SetLens(Lens::Duplicates));
        }

        for (key, act) in [
            (Key::I, UiAction::ToggleCase),
            (Key::U, UiAction::TogglePathMode),
            (Key::B, UiAction::ToggleWholeWord),
            (Key::R, UiAction::ToggleRegex),
            (Key::M, UiAction::ToggleDiacritics),
        ] {
            if consume_once(i, Modifiers::CTRL, key) {
                pending_action = Some(act);
            }
        }

        // Search History (`Alt+Up` / `Alt+Down`) preserving unsaved draft query.
        if consume_once(i, Modifiers::ALT, Key::ArrowUp) && !app.history.is_empty() {
            let pos = match app.history_pos {
                None => {
                    app.history_draft = app.query.clone();
                    app.history.len() - 1
                }
                Some(p) => p.saturating_sub(1),
            };
            app.history_pos = Some(pos);
            app.query = app.history[pos].clone();
            if app.lens == Lens::Storage || (app.lens == Lens::Recent && app.auto_opened_recent) {
                app.auto_opened_recent = false;
                if app.lens == Lens::Storage && app.scope_dir.as_deref() == Some("/") {
                    app.scope_dir = None;
                }
                app.lens = Lens::Files;
            }
            app.list_active = false;
            app.focus_search_box = true;
            dispatch_query = true;
        }
        if consume_once(i, Modifiers::ALT, Key::ArrowDown)
            && !app.history.is_empty()
            && let Some(p) = app.history_pos
        {
            if p + 1 < app.history.len() {
                app.history_pos = Some(p + 1);
                app.query = app.history[p + 1].clone();
            } else {
                app.history_pos = None;
                app.query = std::mem::take(&mut app.history_draft);
            }
            if !app.query.trim().is_empty()
                && (app.lens == Lens::Storage
                    || (app.lens == Lens::Recent && app.auto_opened_recent))
            {
                app.auto_opened_recent = false;
                if app.lens == Lens::Storage && app.scope_dir.as_deref() == Some("/") {
                    app.scope_dir = None;
                }
                app.lens = Lens::Files;
            }
            app.list_active = false;
            app.focus_search_box = true;
            dispatch_query = true;
        }

        // Keyboard tree navigation in `Storage` lens (plus Copy/Trash ONLY when `inspected_override` is active)!
        if app.lens == Lens::Storage && !auxiliary_input_focused {
            if app.inspected_override.is_some() {
                if consume_once(i, Modifiers::CTRL | Modifiers::SHIFT, Key::C)
                    || (!(search_has_focus && search_has_selection)
                        && (consume_once(i, Modifiers::CTRL, Key::C)
                            || consume_copy_event_if_no_sel(i)))
                {
                    pending_action = Some(UiAction::CopySelectedPaths);
                }
                if consume_once(i, Modifiers::CTRL, Key::Delete)
                    || ((!search_has_focus || app.query.is_empty())
                        && consume_once(i, Modifiers::NONE, Key::Delete))
                {
                    pending_action = Some(UiAction::AskTrashSelected);
                }
            }
            if storage_subdir_count > 0 {
                if consume_repeatable(i, Modifiers::NONE, Key::ArrowDown) {
                    app.storage_cursor = (app.storage_cursor + 1).min(storage_subdir_count - 1);
                } else if consume_repeatable(i, Modifiers::NONE, Key::ArrowUp) {
                    app.storage_cursor = app.storage_cursor.saturating_sub(1);
                } else if consume_once(i, Modifiers::NONE, Key::Enter) {
                    pending_action = app.storage_drill_cursor_action();
                }
            }
            return;
        }

        // List navigation & actions when in a file-listing lens and NOT typing in an auxiliary box.
        if app.lens != Lens::Storage && !auxiliary_input_focused && !app.hits.is_empty() {
            let last = app.hits.len() - 1;
            let page_step = app.visible_page_rows.max(5);
            let cur = app.selection.primary(app.hits.len());
            let list_owns_plain_keys = app.list_active || !search_has_focus || app.query.is_empty();

            if list_owns_plain_keys && consume_once(i, Modifiers::CTRL, Key::A) {
                app.selection.select_all(&app.hits);
                app.sync_compare_verdict_to_selection();
            }

            let mut nav: Option<(usize, bool)> = None;
            if consume_repeatable(i, Modifiers::NONE, Key::ArrowDown) {
                nav = Some((cur.map_or(0, |k| (k + 1).min(last)), false));
            } else if consume_repeatable(i, Modifiers::SHIFT, Key::ArrowDown) {
                nav = Some((cur.map_or(0, |k| (k + 1).min(last)), true));
            } else if consume_repeatable(i, Modifiers::NONE, Key::ArrowUp) {
                nav = Some((cur.map_or(0, |k| k.saturating_sub(1)), false));
            } else if consume_repeatable(i, Modifiers::SHIFT, Key::ArrowUp) {
                nav = Some((cur.map_or(0, |k| k.saturating_sub(1)), true));
            } else if consume_repeatable(i, Modifiers::NONE, Key::PageDown) {
                nav = Some((cur.map_or(0, |k| (k + page_step).min(last)), false));
            } else if consume_repeatable(i, Modifiers::SHIFT, Key::PageDown) {
                nav = Some((cur.map_or(0, |k| (k + page_step).min(last)), true));
            } else if consume_repeatable(i, Modifiers::NONE, Key::PageUp) {
                nav = Some((cur.map_or(0, |k| k.saturating_sub(page_step)), false));
            } else if consume_repeatable(i, Modifiers::SHIFT, Key::PageUp) {
                nav = Some((cur.map_or(0, |k| k.saturating_sub(page_step)), true));
            } else if list_owns_plain_keys && consume_once(i, Modifiers::NONE, Key::Home) {
                nav = Some((0, false));
            } else if list_owns_plain_keys && consume_once(i, Modifiers::NONE, Key::End) {
                nav = Some((last, false));
            } else if consume_once(i, Modifiers::ALT, Key::Home) {
                nav = Some((0, false));
            } else if consume_once(i, Modifiers::ALT, Key::End) {
                nav = Some((last, false));
            }

            if let Some((target, shift)) = nav {
                app.list_active = true;
                app.inspected_override = None;
                app.selection.move_to(target, shift, &app.hits);
                app.sync_compare_verdict_to_selection();
                app.scroll_to_selected = true;
                app.preview_focus_line = None;
                app.maybe_load_preview();
            }

            if consume_once(i, Modifiers::CTRL | Modifiers::SHIFT, Key::C)
                || (!(search_has_focus && search_has_selection)
                    && (consume_once(i, Modifiers::CTRL, Key::C)
                        || consume_copy_event_if_no_sel(i)))
            {
                pending_action = Some(UiAction::CopySelectedPaths);
            }

            if consume_once(i, Modifiers::CTRL, Key::Delete)
                || (list_owns_plain_keys && consume_once(i, Modifiers::NONE, Key::Delete))
            {
                pending_action = Some(UiAction::AskTrashSelected);
            }
        }

        // `Enter` / `Ctrl+Enter`: ONLY when search box or nothing/list has focus,
        // non-repeating, and gated on `displayed_seq == search_seq`.
        let list_or_search_owns_enter = app.lens != Lens::Storage
            && !auxiliary_input_focused
            && (search_has_focus || focused_id.is_none());
        if list_or_search_owns_enter {
            let enter_plain = consume_once(i, Modifiers::NONE, Key::Enter);
            let enter_ctrl = !enter_plain && consume_once(i, Modifiers::CTRL, Key::Enter);
            if enter_plain || enter_ctrl {
                if app.displayed_seq != app.search_seq {
                    app.pending_enter = Some((app.search_seq, enter_ctrl));
                } else {
                    pending_action = app.build_enter_action(enter_ctrl);
                }
            }
        }
    });

    if saw_user_activity {
        app.note_user_activity();
    }

    // 2. Post-input side effects safely outside `ctx.input_mut`.
    if want_close_window {
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        return;
    }
    if focus_search_immediately {
        ctx.memory_mut(|m| m.request_focus(search_id));
    }
    if want_close_popups {
        egui::Popup::close_all(ctx);
    }
    if let Some(pidx) = run_palette_index {
        let entries = build_palette_entries(app);
        if let Some(chosen) = entries.get(pidx) {
            let act = chosen.action.clone();
            app.close_palette_and_refocus();
            app.execute_action(ctx, act);
        }
    }
    if dispatch_query {
        app.dispatch_user_active_lens();
    }
    if let Some(act) = pending_action {
        app.execute_action(ctx, act);
    }
}

fn consume_once(i: &mut egui::InputState, mods: Modifiers, key: Key) -> bool {
    if let Some(pos) = i.events.iter().position(|ev| {
        matches!(
            ev,
            Event::Key {
                key: k,
                pressed: true,
                repeat: false,
                modifiers: m,
                ..
            } if *k == key && modifiers_match(*m, mods)
        )
    }) {
        i.events.remove(pos);
        true
    } else {
        i.events.retain(|ev| {
            !matches!(
                ev,
                Event::Key {
                    key: k,
                    pressed: true,
                    repeat: true,
                    modifiers: m,
                    ..
                } if *k == key && modifiers_match(*m, mods)
            )
        });
        false
    }
}

fn consume_repeatable(i: &mut egui::InputState, mods: Modifiers, key: Key) -> bool {
    if let Some(pos) = i.events.iter().position(|ev| {
        matches!(
            ev,
            Event::Key {
                key: k,
                pressed: true,
                modifiers: m,
                ..
            } if *k == key && modifiers_match(*m, mods)
        )
    }) {
        i.events.remove(pos);
        true
    } else {
        false
    }
}

fn consume_copy_event_if_no_sel(i: &mut egui::InputState) -> bool {
    if let Some(pos) = i.events.iter().position(|ev| matches!(ev, Event::Copy)) {
        i.events.remove(pos);
        true
    } else {
        false
    }
}

/// Blocks text, paste, cut, backspace, delete, and background keystrokes while Help modal is open.
fn strip_all_editing_events(i: &mut egui::InputState) {
    i.events.retain(|ev| {
        !matches!(
            ev,
            Event::Text(_) | Event::Paste(_) | Event::Cut | Event::Key { .. }
        )
    });
}

fn modifiers_match(actual: Modifiers, expected: Modifiers) -> bool {
    let ctrl_actual = actual.ctrl || actual.command;
    let ctrl_expected = expected.ctrl || expected.command;
    ctrl_actual == ctrl_expected && actual.alt == expected.alt && actual.shift == expected.shift
}
