//! Single-owner, deadlock-free keyboard & focus handling.
//! INVARIANT: Never call ANY `ctx.*` method inside `ctx.input` or `ctx.input_mut`.

use eframe::egui::{self, Event, Key, Modifiers, TextEdit};

use crate::app::{
    BOOKMARK_INPUT_ID, FOLDER_PICKER_INPUT_ID, Lens, SEARCH_INPUT_ID, UiAction, ZenFindApp,
};
use crate::view_modals::{PALETTE_INPUT_ID, build_palette_entries};

pub fn handle_shortcuts(app: &mut ZenFindApp, ctx: &egui::Context) {
    // 1. Read all Context/Memory state BEFORE touching `ctx.input_mut`.
    let focused_id = ctx.memory(|m| m.focused());
    let any_popup_open = egui::Popup::is_any_open(ctx);
    let search_id = egui::Id::unique(SEARCH_INPUT_ID);
    let palette_id = egui::Id::unique(PALETTE_INPUT_ID);
    let folder_id = egui::Id::unique(FOLDER_PICKER_INPUT_ID);
    let bookmark_id = egui::Id::unique(BOOKMARK_INPUT_ID);

    let search_has_focus = focused_id == Some(search_id);
    let palette_has_focus = focused_id == Some(palette_id);
    let folder_has_focus = focused_id == Some(folder_id);
    let auxiliary_input_focused =
        app.content_input_focused || focused_id == Some(bookmark_id) || folder_has_focus;

    let search_range = TextEdit::load_state(ctx, search_id).and_then(|s| s.cursor.char_range());
    let search_has_selection = search_range.is_some_and(|r| r.primary != r.secondary);
    let label_has_selection = ctx
        .with_plugin::<egui::text_selection::LabelSelectionState, _>(|s| s.has_selection())
        .unwrap_or(false);
    let search_caret_at_start = search_range.is_none_or(|r| {
        r.primary.index == egui::text::CharIndex(0) && r.secondary.index == egui::text::CharIndex(0)
    });

    let palette_len = if app.show_palette {
        app.frame_palette_entries = build_palette_entries(app);
        app.frame_palette_entries.len()
    } else {
        app.frame_palette_entries.clear();
        0
    };
    let folder_choices_len = if app.show_folder_picker {
        app.frame_folder_choices = app.build_folder_choices();
        app.frame_folder_choices.len()
    } else {
        app.frame_folder_choices.clear();
        0
    };
    let pasted_folder = app.detected_pasted_folder();
    let inspected_folder_path = app
        .inspected_hit()
        .filter(|h| h.is_dir)
        .map(|h| h.path.clone());
    let storage_subdir_count = app
        .storage_stats
        .as_ref()
        .map_or(0, |s| s.top_subdirs.len());

    // One Help page: the window less the modal's margins and title, keeping a little overlap.
    let help_page = (ctx.content_rect().height() - 180.0).max(120.0);

    let mut want_close_window = false;
    let mut want_close_popups = false;
    let mut want_clear_label_selection = false;
    let mut focus_search_immediately = false;
    let mut pending_action: Option<UiAction> = None;
    let mut dispatch_query = false;
    let mut run_palette_index: Option<usize> = None;
    let mut run_folder_index: Option<usize> = None;
    let mut saw_user_activity = false;

    ctx.input_mut(|i| {
        if !i.pointer.primary_down() {
            app.os_drag_started_for_gesture = false;
        }
        if !i.events.is_empty() {
            saw_user_activity = true;
        }

        // Quit: ONLY `Ctrl+Q` (`M23` — never `Ctrl+W`, which deletes a word in text inputs!).
        if consume_once(i, Modifiers::CTRL, Key::Q) {
            want_close_window = true;
            return;
        }

        // Inline Trash Confirmation: Escape or typing non-whitespace printable text cancels Trash (`Keep`),
        // while `Space` / `Enter` / `Tab` stay available to activate the focused confirmation button!
        if app.pending_trash.is_some() {
            if consume_once(i, Modifiers::NONE, Key::Escape) {
                app.cancel_pending_trash();
                focus_search_immediately = true;
                return;
            }
            let typed_printable = i.events.iter().any(|ev| {
                matches!(ev, Event::Text(s) if s.chars().any(|c| !c.is_control() && !c.is_whitespace()))
                    || matches!(ev, Event::Paste(s) if !s.is_empty())
            });
            if typed_printable {
                app.cancel_pending_trash();
                focus_search_immediately = true;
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
            } else if step_modal_cursor(
                i,
                &mut app.palette_cursor,
                &mut app.palette_scroll_to_cursor,
                palette_len,
            ) {
            } else if consume_once(i, Modifiers::NONE, Key::Enter) && palette_len > 0 {
                run_palette_index = Some(app.palette_cursor.min(palette_len - 1));
            } else if !palette_has_focus {
                app.focus_palette_input = true;
            }
            return;
        }

        // Folder Scope Picker (`Ctrl+O`) open/close & keyboard navigation.
        if consume_once(i, Modifiers::CTRL, Key::O) {
            if app.show_folder_picker {
                app.close_folder_picker_and_refocus();
            } else {
                want_close_popups = true;
                app.open_folder_picker();
            }
            return;
        }
        if app.show_folder_picker {
            if consume_once(i, Modifiers::NONE, Key::Escape) {
                app.close_folder_picker_and_refocus();
            } else if step_modal_cursor(
                i,
                &mut app.folder_cursor,
                &mut app.folder_scroll_to_cursor,
                folder_choices_len,
            ) {
            } else if consume_once(i, Modifiers::NONE, Key::Enter) {
                if app.folder_query.trim().is_empty() || app.folder_displayed_seq == app.folder_seq
                {
                    run_folder_index = (folder_choices_len > 0).then_some(app.folder_cursor);
                } else {
                    // Results for this text are still on the way: run the choice when they land.
                    app.pending_folder_enter = Some(app.folder_seq);
                }
            } else if !folder_has_focus {
                app.focus_folder_input = true;
            }
            return;
        }

        // Search Reference Modal (`F1`) — swallow ALL background editing keys.
        if consume_once(i, Modifiers::NONE, Key::F1) {
            if app.show_help_modal {
                app.close_help_and_refocus();
            } else {
                app.show_folder_picker = false;
                app.show_help_modal = true;
            }
            return;
        }
        if app.show_help_modal {
            if consume_once(i, Modifiers::NONE, Key::Escape) {
                app.close_help_and_refocus();
            }
            for (key, delta) in [
                (Key::ArrowDown, 40.0),
                (Key::ArrowUp, -40.0),
                (Key::PageDown, help_page),
                (Key::PageUp, -help_page),
                // Far past either end; the scroll area stops at its own limits.
                (Key::End, 100_000.0),
                (Key::Home, -100_000.0),
            ] {
                if consume_repeatable(i, Modifiers::NONE, key) {
                    app.help_scroll_delta += delta;
                }
            }
            strip_all_editing_events(i);
            return;
        }

        // Layered `Escape`: popup -> content bar -> label selection -> query -> scope chip.
        if consume_once(i, Modifiers::NONE, Key::Escape) {
            if any_popup_open {
                want_close_popups = true;
                app.focus_search_box = true;
            } else if app.show_content_bar {
                app.close_content_bar();
            } else if label_has_selection {
                want_clear_label_selection = true;
                app.focus_search_box = true;
            } else if !app.query.is_empty() {
                app.push_history();
                app.query.clear();
                app.history_pos = None;
                app.focus_search_box = true;
                dispatch_query = true;
            } else if app.scope_dir.is_some() {
                pending_action = Some(UiAction::SetScope(None));
            }
            return;
        }

        // Open popup menu owns keyboard focus (except `Ctrl+D` bookmark shortcut).
        if any_popup_open {
            if consume_once(i, Modifiers::CTRL, Key::D) {
                want_close_popups = true;
                pending_action = Some(UiAction::ToggleBookmarkCurrent);
            }
            return;
        }

        // Backspace at caret 0 on an empty search box steps up (`Storage`) or clears Scope chip.
        if search_has_focus
            && app.query.is_empty()
            && search_caret_at_start
            && consume_once(i, Modifiers::NONE, Key::Backspace)
        {
            if app.lens == Lens::Storage {
                pending_action = app.storage_step_up_action();
                return;
            } else if app.scope_dir.is_some() {
                pending_action = Some(UiAction::SetScope(None));
                return;
            }
        }

        // Folder Scope Back / Forward (`Alt+Left` / `Alt+Right` + Mouse Back / Forward buttons).
        if consume_once(i, Modifiers::ALT, Key::ArrowLeft)
            || consume_pointer_button(i, egui::PointerButton::Extra1)
        {
            pending_action = Some(UiAction::ScopeBack);
            return;
        }
        if consume_once(i, Modifiers::ALT, Key::ArrowRight)
            || consume_pointer_button(i, egui::PointerButton::Extra2)
        {
            pending_action = Some(UiAction::ScopeForward);
            return;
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
        for (mods, key, act) in [
            (Modifiers::CTRL, Key::G, UiAction::ToggleContentBar),
            (Modifiers::CTRL, Key::E, UiAction::ExportCsv),
            (Modifiers::CTRL, Key::D, UiAction::ToggleBookmarkCurrent),
            (Modifiers::ALT, Key::P, UiAction::TogglePreview),
            (Modifiers::ALT, Key::Num1, UiAction::SetLens(Lens::Files)),
            (Modifiers::ALT, Key::Num2, UiAction::SetLens(Lens::Storage)),
            (Modifiers::ALT, Key::Num3, UiAction::SetLens(Lens::Recent)),
            (
                Modifiers::ALT,
                Key::Num4,
                UiAction::SetLens(Lens::Duplicates),
            ),
            (Modifiers::CTRL, Key::I, UiAction::ToggleCase),
            (Modifiers::CTRL, Key::U, UiAction::TogglePathMode),
            (Modifiers::CTRL, Key::B, UiAction::ToggleWholeWord),
            (Modifiers::CTRL, Key::R, UiAction::ToggleRegex),
            (Modifiers::CTRL, Key::M, UiAction::ToggleDiacritics),
        ] {
            if consume_once(i, mods, key) {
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
            app.upgrade_lens_on_query_edit();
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
            if !app.query.trim().is_empty() {
                app.upgrade_lens_on_query_edit();
            }
            app.list_active = false;
            app.focus_search_box = true;
            dispatch_query = true;
        }

        let can_intercept_copy = !label_has_selection
            && (app.list_active
                || (search_has_focus && !search_has_selection)
                || focused_id.is_none());

        if search_has_focus
            && i.events.iter().any(|ev| {
                is_pressed_key(ev, Modifiers::NONE, Key::ArrowLeft, None)
                    || is_pressed_key(ev, Modifiers::NONE, Key::ArrowRight, None)
            })
        {
            app.list_active = false;
        }

        // Keyboard tree navigation in `Storage` lens (plus Copy/Trash ONLY when `inspected_override` is active).
        if app.lens == Lens::Storage && !auxiliary_input_focused {
            if app.inspected_override.is_some()
                && let Some(act) = consume_copy_or_trash(
                    i,
                    can_intercept_copy,
                    !search_has_focus || app.query.is_empty(),
                )
            {
                pending_action = Some(act);
            }
            if step_modal_cursor(
                i,
                &mut app.storage_cursor,
                &mut app.storage_scroll_to_cursor,
                storage_subdir_count,
            ) {
                // Moving through subfolders hands `Enter` back to drilling in.
                app.inspected_override = None;
            } else if search_has_focus || focused_id.is_none() {
                let enter_plain = consume_once(i, Modifiers::NONE, Key::Enter);
                let enter_ctrl = !enter_plain && consume_once(i, Modifiers::CTRL, Key::Enter);
                if app.inspected_override.is_some() && (enter_plain || enter_ctrl) {
                    pending_action = app.build_enter_action(enter_ctrl);
                } else if enter_plain {
                    pending_action = app.storage_drill_cursor_action();
                }
            }
            return;
        }

        // The pasted-folder banner advertises `Tab`, so it wins over the selected row's `Tab`.
        if !auxiliary_input_focused
            && let Some(ref pasted) = pasted_folder
            && consume_once(i, Modifiers::NONE, Key::Tab)
        {
            pending_action = Some(UiAction::EnterFolder(pasted.clone()));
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
                app.on_list_selection_changed();
            }

            let down = cur.map_or(0, |k| (k + 1).min(last));
            let up = cur.map_or(0, |k| k.saturating_sub(1));
            let pg_down = cur.map_or(0, |k| (k + page_step).min(last));
            let pg_up = cur.map_or(0, |k| k.saturating_sub(page_step));

            let mut nav: Option<(usize, bool)> = None;
            for (mods, key, target, shift) in [
                (Modifiers::NONE, Key::ArrowDown, down, false),
                (Modifiers::SHIFT, Key::ArrowDown, down, true),
                (Modifiers::NONE, Key::ArrowUp, up, false),
                (Modifiers::SHIFT, Key::ArrowUp, up, true),
                (Modifiers::NONE, Key::PageDown, pg_down, false),
                (Modifiers::SHIFT, Key::PageDown, pg_down, true),
                (Modifiers::NONE, Key::PageUp, pg_up, false),
                (Modifiers::SHIFT, Key::PageUp, pg_up, true),
            ] {
                if consume_repeatable(i, mods, key) {
                    nav = Some((target, shift));
                    break;
                }
            }
            if nav.is_none() {
                if (list_owns_plain_keys && consume_once(i, Modifiers::NONE, Key::Home))
                    || consume_once(i, Modifiers::ALT, Key::Home)
                {
                    nav = Some((0, false));
                } else if (list_owns_plain_keys && consume_once(i, Modifiers::NONE, Key::End))
                    || consume_once(i, Modifiers::ALT, Key::End)
                {
                    nav = Some((last, false));
                }
            }

            if let Some((target, shift)) = nav {
                app.selection.move_to(target, shift, &app.hits);
                app.scroll_to_selected = true;
                app.on_list_selection_changed();
            }

            if let Some(act) = consume_copy_or_trash(i, can_intercept_copy, list_owns_plain_keys) {
                pending_action = Some(act);
            }

            if let Some(ref dir) = inspected_folder_path
                && (consume_once(i, Modifiers::NONE, Key::Tab)
                    || (list_owns_plain_keys && consume_once(i, Modifiers::CTRL, Key::ArrowRight)))
            {
                pending_action = Some(UiAction::EnterFolder(dir.clone()));
                return;
            }
        }

        // `Enter` / `Ctrl+Enter`: ONLY when search box or nothing/list has focus, non-repeating.
        if app.lens != Lens::Storage
            && !auxiliary_input_focused
            && (search_has_focus || focused_id.is_none())
        {
            let enter_plain = consume_once(i, Modifiers::NONE, Key::Enter);
            let enter_ctrl = !enter_plain && consume_once(i, Modifiers::CTRL, Key::Enter);
            if enter_plain || enter_ctrl {
                if app.displayed_seq != app.search_seq && !app.in_flight_is_bg_refresh {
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
    if want_clear_label_selection {
        let _ = ctx.with_plugin::<egui::text_selection::LabelSelectionState, _>(|s| {
            *s = Default::default();
        });
    }
    if let Some(pidx) = run_palette_index
        && let Some(act) = app
            .frame_palette_entries
            .get(pidx)
            .map(|e| e.action.clone())
    {
        app.frame_palette_entries.clear();
        app.close_palette_and_refocus();
        app.execute_action(ctx, act);
    }
    if let Some(fidx) = run_folder_index {
        let choices = std::mem::take(&mut app.frame_folder_choices);
        app.run_folder_choice_from(ctx, &choices, fidx);
    }
    if dispatch_query {
        app.dispatch_user_active_lens();
    }
    if let Some(act) = pending_action {
        app.execute_action(ctx, act);
    }
}

fn step_modal_cursor(
    i: &mut egui::InputState,
    cursor: &mut usize,
    scroll_flag: &mut bool,
    len: usize,
) -> bool {
    if len == 0 {
        return false;
    }
    if consume_repeatable(i, Modifiers::NONE, Key::ArrowDown) {
        *cursor = (*cursor + 1).min(len - 1);
        *scroll_flag = true;
        true
    } else if consume_repeatable(i, Modifiers::NONE, Key::ArrowUp) {
        *cursor = cursor.saturating_sub(1);
        *scroll_flag = true;
        true
    } else if consume_repeatable(i, Modifiers::NONE, Key::PageDown) {
        *cursor = (*cursor + 8).min(len - 1);
        *scroll_flag = true;
        true
    } else if consume_repeatable(i, Modifiers::NONE, Key::PageUp) {
        *cursor = cursor.saturating_sub(8);
        *scroll_flag = true;
        true
    } else if i.consume_key(Modifiers::CTRL, Key::Home) {
        *cursor = 0;
        *scroll_flag = true;
        true
    } else if i.consume_key(Modifiers::CTRL, Key::End) {
        *cursor = len - 1;
        *scroll_flag = true;
        true
    } else {
        false
    }
}

fn consume_copy_or_trash(
    i: &mut egui::InputState,
    can_intercept_copy: bool,
    plain_delete_ok: bool,
) -> Option<UiAction> {
    let mut out = None;
    let shift_held = i.modifiers.shift;
    if consume_once(i, Modifiers::CTRL | Modifiers::SHIFT, Key::C)
        || (shift_held && consume_matching_event(i, |ev| matches!(ev, Event::Copy)))
    {
        out = Some(UiAction::CopySelectedFiles);
    } else if can_intercept_copy
        && (consume_once(i, Modifiers::CTRL, Key::C)
            || (!shift_held && consume_matching_event(i, |ev| matches!(ev, Event::Copy))))
    {
        out = Some(UiAction::CopySelectedPaths);
    }
    if consume_once(i, Modifiers::CTRL, Key::Delete)
        || (plain_delete_ok && consume_once(i, Modifiers::NONE, Key::Delete))
    {
        out = Some(UiAction::AskTrashSelected);
    }
    out
}

fn consume_matching_event(i: &mut egui::InputState, mut pred: impl FnMut(&Event) -> bool) -> bool {
    if let Some(pos) = i.events.iter().position(&mut pred) {
        i.events.remove(pos);
        true
    } else {
        false
    }
}

fn is_pressed_key(ev: &Event, mods: Modifiers, key: Key, repeat_filter: Option<bool>) -> bool {
    matches!(
        ev,
        Event::Key {
            key: k,
            pressed: true,
            repeat,
            modifiers: m,
            ..
        } if *k == key
            && modifiers_match(*m, mods)
            && repeat_filter.is_none_or(|want| *repeat == want)
    )
}

fn consume_once(i: &mut egui::InputState, mods: Modifiers, key: Key) -> bool {
    if consume_matching_event(i, |ev| is_pressed_key(ev, mods, key, Some(false))) {
        true
    } else {
        i.events
            .retain(|ev| !is_pressed_key(ev, mods, key, Some(true)));
        false
    }
}

fn consume_repeatable(i: &mut egui::InputState, mods: Modifiers, key: Key) -> bool {
    consume_matching_event(i, |ev| is_pressed_key(ev, mods, key, None))
}

fn consume_pointer_button(i: &mut egui::InputState, button: egui::PointerButton) -> bool {
    consume_matching_event(
        i,
        |ev| matches!(ev, Event::PointerButton { button: b, pressed: true, .. } if *b == button),
    )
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
    (actual.ctrl || actual.command) == (expected.ctrl || expected.command)
        && actual.alt == expected.alt
        && actual.shift == expected.shift
}
