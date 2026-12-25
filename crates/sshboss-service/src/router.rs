//! Request envelope validation and sync/async route dispatch for `CommanderService`.

use super::*;

/// Mutable state of one automation script run: the variables scripts can
/// read, the results answered so far, and where execution stopped.
#[derive(Default)]
struct AutomationRunState {
    vars: std::collections::HashMap<String, Value>,
    results: Vec<AutomationStepResult>,
    steps: usize,
    stopped_at: Option<usize>,
}

impl CommanderService {
    /// Answer a local or file-backed route without waiting: for native host code
    /// that has no runtime. Everything else needs `dispatch_async`.
    pub fn dispatch(&self, req: ApiEnvelope) -> ApiReply {
        let answer = |req: ApiEnvelope| match self.before_dispatch(&req) {
            Ok(()) => self.dispatch_local(req),
            Err(error) => error,
        };
        if Self::needs_exclusive_config_activity(&req) {
            let Ok(_guard) = self.config_activity.try_write() else {
                return api_error(503, "Configuration is busy; try again.");
            };
            return answer(req);
        }
        let Ok(_guard) = self.config_activity.try_read() else {
            return api_error(503, "Configuration is busy with recovery or a full backup restore.");
        };
        answer(req)
    }

    /// Largest envelope the local automation channel accepts. The channel is
    /// local and one request per connection; a larger body is a mistake, or an
    /// attempt to make the application buffer it.
    pub const AUTOMATION_MAX_ENVELOPE: usize = 1 << 20;

    /// Run one request delivered by the local automation channel: the same
    /// envelope the page sends, from a script that holds this instance's token.
    ///
    /// The channel adds reach, not privilege. It dispatches through the same
    /// dispatcher the window uses, so a route that withholds something from the
    /// page withholds it here too, and every guard the route carries applies
    /// unchanged. What it cannot reach is a non-API path, or a method the local
    /// API does not serve.
    pub async fn dispatch_automation(&self, envelope: &str) -> (u16, String) {
        match Self::automation_envelope(envelope) {
            Ok(req) => {
                let reply = self.dispatch_async(req).await;
                (reply.status, serde_json::json!({"status": reply.status, "payload": reply.payload}).to_string())
            }
            Err(reply) => reply,
        }
    }

    /// The channel's own guards: a size cap checked before anything parses, a
    /// JSON object envelope, GET or POST, and an `/api/` path.
    pub(crate) fn automation_envelope(envelope: &str) -> Result<ApiEnvelope, (u16, String)> {
        if envelope.len() > Self::AUTOMATION_MAX_ENVELOPE {
            return Err(automation_error(413, "An automation request must be 1 MiB or smaller."));
        }
        let Ok(req) = serde_json::from_str::<ApiEnvelope>(envelope) else {
            return Err(automation_error(400, "An automation request must be a JSON object with a method and a path."));
        };
        if !matches!(req.method.to_ascii_uppercase().as_str(), "GET" | "POST") {
            return Err(automation_error(400, "An automation request must use GET or POST."));
        }
        if !req.path.starts_with("/api/") {
            return Err(automation_error(400, "Automation requests address the local API only (/api/...)."));
        }
        Ok(req)
    }

    /// Run a script: one action per line, each dispatched where the page's own
    /// request goes (`crates/sshboss-service/src/automation_script.rs` holds the
    /// vocabulary).
    ///
    /// Every line is parsed before any of them runs, so a typo in the last line
    /// cannot leave the first two done and the rest unread. The lines then run in
    /// order and the script stops at the first route that refuses: a later line
    /// usually depends on an earlier one - `open-tab` before `list-remote`, a
    /// transfer before the `transfers` that waits for it - and continuing past a
    /// refusal turns one failure into a page of unrelated ones.
    ///
    /// The answer is `200` with a `success` of its own, because the script ran:
    /// whether the work it asked for succeeded is in each result's status and in
    /// `stopped_at`, which names the line that refused.
    pub(crate) async fn handle_automation_run(&self, body: Value) -> ApiReply {
        let lines: Vec<String> = match (body.get("script").and_then(Value::as_str), body.get("lines")) {
            (Some(script), _) => script.lines().map(str::to_string).collect(),
            (None, Some(Value::Array(items))) => {
                let mut lines = Vec::with_capacity(items.len());
                for item in items {
                    let Some(line) = item.as_str() else {
                        return api_error(400, "Every entry in `lines` must be a string.");
                    };
                    lines.push(line.to_string());
                }
                lines
            }
            (None, Some(_)) => return api_error(400, "`lines` must be an array of strings."),
            (None, None) => return api_error(400, "A script needs `script` text or a `lines` array."),
        };
        // Comments and blank lines are what make a script readable; they are not
        // lines the vocabulary has to know about.
        let lines: Vec<String> = lines
            .into_iter()
            .filter(|line| {
                let trimmed = line.trim();
                !trimmed.is_empty() && !trimmed.starts_with('#')
            })
            .collect();
        if lines.is_empty() {
            return api_error(400, "The script has no lines to run.");
        }
        if lines.len() > automation_script::MAX_SCRIPT_LINES {
            return api_error(400, format!("A script may run at most {} lines.", automation_script::MAX_SCRIPT_LINES));
        }
        // The whole script is parsed and every action line validated
        // before anything runs; `$variable` references resolve during
        // execution, when loop iterations have values to expand.
        let statements = match automation_script::parse_script(&lines) {
            Ok(statements) => statements,
            Err(error) => return api_error(400, error),
        };
        let mut state = AutomationRunState::default();
        self.exec_automation_statements(&statements, &mut state).await;
        ApiReply::ok(AutomationRunResponse {
            success: state.stopped_at.is_none(),
            results: state.results,
            stopped_at: state.stopped_at,
        })
    }

    /// Record a refusal that stops the script without dispatching: a bad
    /// expansion, a condition that cannot be evaluated, a loop over
    /// something that is not a list, or the step cap.
    fn stop_automation_at(state: &mut AutomationRunState, line: usize, action: &str, error: String) {
        state.results.push(AutomationStepResult {
            line,
            action: action.to_string(),
            status: 400,
            payload: json!({"success": false, "error": error}),
        });
        state.stopped_at = Some(line);
    }

    /// Run one action-shaped statement: expand its arguments, dispatch,
    /// remember `$result`/`$status`, and — for `capture` — keep the
    /// payload. Returns false when the script must stop.
    async fn exec_automation_action(
        &self,
        line: usize,
        action: &automation_script::Action,
        args: &[String],
        capture: Option<&str>,
        state: &mut AutomationRunState,
    ) -> bool {
        if state.steps >= automation_script::MAX_SCRIPT_STEPS {
            Self::stop_automation_at(
                state,
                line,
                action.name,
                format!("the script ran its {} actions; refusing to run more", automation_script::MAX_SCRIPT_STEPS),
            );
            return false;
        }
        let invocation = match automation_script::build_invocation(action, args, Some(&state.vars)) {
            Ok(invocation) => invocation,
            Err(error) => {
                Self::stop_automation_at(state, line, action.name, error.to_string());
                return false;
            }
        };
        state.steps += 1;
        let reply = self.dispatch_async(invocation.envelope).await;
        let failed = reply.status >= 400;
        state.vars.insert("result".to_string(), reply.payload.clone());
        state.vars.insert("status".to_string(), json!(reply.status));
        if let Some(name) = capture {
            if !failed {
                state.vars.insert(name.to_string(), reply.payload.clone());
            }
        }
        state.results.push(AutomationStepResult {
            line,
            action: action.name.to_string(),
            status: reply.status,
            payload: reply.payload,
        });
        if failed {
            state.stopped_at = Some(line);
        }
        !failed
    }

    /// Execute statements in order, stopping at the first refusal. Loops
    /// re-enter with the same variable map, so a `set` inside a body is
    /// visible after it, and `$result`/`$status` always name the last
    /// action that ran.
    async fn exec_automation_statements(
        &self,
        statements: &[automation_script::Statement],
        state: &mut AutomationRunState,
    ) {
        use automation_script::Statement;
        for statement in statements {
            if state.stopped_at.is_some() {
                return;
            }
            match statement {
                Statement::Action { line, action, args } => {
                    self.exec_automation_action(*line, action, args, None, state).await;
                }
                Statement::Capture { line, name, action, args } => {
                    self.exec_automation_action(*line, action, args, Some(name), state).await;
                }
                Statement::Set { line, name, raw_value } => {
                    match automation_script::expand_variables(raw_value, &state.vars) {
                        Ok(expanded) => {
                            let value = automation_script::argument_value(&expanded);
                            state.vars.insert(name.clone(), value);
                        }
                        Err(error) => Self::stop_automation_at(state, *line, "set", error),
                    }
                }
                Statement::If { line, condition, then_body, else_body } => {
                    match automation_script::eval_condition(condition, &state.vars) {
                        // Boxed: each branch re-enters this function, and an
                        // async fn cannot hold its own future by value.
                        Ok(true) => Box::pin(self.exec_automation_statements(then_body, state)).await,
                        Ok(false) => Box::pin(self.exec_automation_statements(else_body, state)).await,
                        Err(error) => Self::stop_automation_at(state, *line, "if", error),
                    }
                }
                Statement::Repeat { line, count_raw, body } => {
                    let count = automation_script::expand_variables(count_raw, &state.vars)
                        .ok()
                        .and_then(|text| text.trim().parse::<usize>().ok())
                        .filter(|count| *count <= automation_script::MAX_REPEAT);
                    match count {
                        Some(count) => {
                            for _ in 0..count {
                                if state.stopped_at.is_some() {
                                    break;
                                }
                                Box::pin(self.exec_automation_statements(body, state)).await;
                            }
                        }
                        None => Self::stop_automation_at(
                            state,
                            *line,
                            "repeat",
                            format!("'repeat' needs a count between 0 and {}", automation_script::MAX_REPEAT),
                        ),
                    }
                }
                Statement::Foreach { line, name, list_raw, body } => {
                    let items = automation_script::expand_variables(list_raw, &state.vars)
                        .ok()
                        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                        .and_then(|value| match value {
                            Value::Array(items) => Some(items),
                            _ => None,
                        });
                    match items {
                        Some(items) => {
                            for item in items {
                                if state.stopped_at.is_some() {
                                    break;
                                }
                                state.vars.insert(name.clone(), item);
                                Box::pin(self.exec_automation_statements(body, state)).await;
                            }
                        }
                        None => Self::stop_automation_at(state, *line, "foreach", "'foreach' needs a list value".to_string()),
                    }
                }
            }
        }
    }

    /// Checks and reports every request makes under its configuration permit.
    fn before_dispatch(&self, req: &ApiEnvelope) -> Result<(), ApiReply> {
        self.note_activity();
        if let Some(error) = self.config_dispatch_error(req) { return Err(error); }
        self.note_lost_connections();
        self.report_refusals();
        Ok(())
    }

    /// Stamp API activity for vault idle auto-lock, lock the vault when the
    /// configured idle limit has already passed (checked against the
    /// *previous* stamp, so this request does not mask its own lateness),
    /// and arm the background watcher on first use where a runtime exists.
    /// Without a runtime the lazy per-request check still applies.
    fn note_activity(&self) {
        let now = sshboss_types::date::unix_now_ms();
        let (previous_activity, arm_watcher) = {
            let mut state = self.state.lock().expect("state mutex");
            let previous = state.last_activity_ms;
            let arm = !state.auto_lock_watcher_armed;
            if arm {
                state.auto_lock_watcher_armed = true;
            }
            state.last_activity_ms = now;
            (previous, arm)
        };
        self.maybe_auto_lock_vault(previous_activity, now);
        if arm_watcher && tokio::runtime::Handle::try_current().is_ok() {
            let service = self.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                    let last_activity = service.state.lock().expect("state mutex").last_activity_ms;
                    service.maybe_auto_lock_vault(last_activity, sshboss_types::date::unix_now_ms());
                }
            });
        }
    }

    /// Lock the vault when it has sat unlocked past the configured idle
    /// limit, reusing the manual lock's guards: tabs disconnect exactly as
    /// with a hand lock, and busy work (queued transfers, a remote
    /// external-editor upload) returns 409 there, which simply defers the
    /// lock to the next check instead of stranding the work.
    fn maybe_auto_lock_vault(&self, last_activity_ms: u64, now_ms: u64) {
        let minutes = {
            let state = self.state.lock().expect("state mutex");
            let minutes = state.preferences.vault_auto_lock_minutes;
            if minutes == 0
                || last_activity_ms == 0
                || now_ms.saturating_sub(last_activity_ms) < u64::from(minutes) * 60_000
            {
                return;
            }
            minutes
        };
        if !matches!(self.secret_vault.status(&self.config_root()), Ok("unlocked")) {
            return;
        }
        if self.handle_vault_lock().status == 200 {
            self.add_log(&format!("[Vault] Locked automatically after {minutes} idle minute(s)."), "info");
        }
    }

    /// Answer a route that needs neither the network nor the runtime. The caller
    /// holds the configuration permit.
    fn dispatch_local(&self, req: ApiEnvelope) -> ApiReply {
        let method = req.method.to_ascii_uppercase();
        let (raw_path, query_str) = match req.path.split_once('?') {
            Some((p, q)) => (p, q),
            None => (req.path.as_str(), ""),
        };
        let query = parse_query(query_str);
        match (method.as_str(), raw_path) {
            ("GET", "/api/status") => self.handle_status(),
            ("GET", "/api/presets") => self.handle_presets_get(&query),
            ("POST", "/api/presets/save") => self.handle_presets_save(req.body),
            ("POST", "/api/presets/delete") => self.handle_presets_delete(req.body),
            ("GET", "/api/logs/xml") => self.handle_xml_logs_get(),
            ("POST", "/api/logs/xml/clear") => self.handle_xml_logs_clear(),
            ("GET", "/api/android/share/status") => self.handle_android_share_status(),
            ("POST", "/api/android/share/cancel") => self.handle_android_share_cancel(),
            ("GET", "/api/editor/external") => self.handle_external_editor_list(),
            ("GET", "/api/vault/status") => self.handle_vault_status(),
            ("POST", "/api/vault/retry-lock") => self.handle_vault_retry_lock(),
            ("POST", "/api/vault/unlock") => self.handle_vault_unlock(req.body),
            ("POST", "/api/vault/lock") => self.handle_vault_lock(),
            ("POST", "/api/vault/stages/inspect") => self.handle_vault_stage_inspect(),
            ("POST", "/api/vault/stages/remove") => self.handle_vault_stage_remove(req.body),
            ("POST", "/api/vault/change-password") => self.handle_vault_change_password(req.body),
            ("GET", "/api/vault/keys") => self.handle_vault_ssh_keys(),
            ("POST", "/api/vault/keys/import") => self.handle_vault_ssh_key_import(req.body),
            ("POST", "/api/vault/keys/delete") => self.handle_vault_ssh_key_delete(req.body),
            ("POST", "/api/vault/keys/use") => self.handle_vault_ssh_key_use(req.body),
            ("GET", "/api/hostkeys") => self.handle_hostkeys_get(),
            ("POST", "/api/hostkeys") => self.handle_hostkeys_post(req.body),
            ("GET", "/api/local/roots") => self.handle_local_roots(),
            ("GET", "/api/local/list") => self.handle_local_list(&query),
            ("POST", "/api/pane/filter") => self.handle_pane_filter(req.body),
            ("GET", "/api/local/edit") => self.handle_local_edit_get(&query),
            ("GET", "/api/preferences") => self.handle_get_preferences(),
            ("POST", "/api/preferences") => self.handle_save_preferences(req.body),
            ("GET", "/api/sessions") => self.handle_list_sessions(),
            ("GET", "/api/x2go/poll") => self.x2go_poll(&query),
            ("GET", "/api/rdp/poll") => self.rdp_poll(&query),
            ("GET", "/api/monitor/hosts") => self.monitor_hosts(),
            ("GET", "/api/monitor/settings") => self.monitor_settings_get(),
            ("POST", "/api/monitor/settings") => self.monitor_settings_post(req.body),
            ("POST", "/api/backup/portable-export") => self.handle_portable_backup_export(req.body),
            ("POST", "/api/backup/review") => self.handle_portable_backup_review(req.body),
            ("POST", "/api/backup/commit") => self.handle_portable_backup_commit(req.body),
            ("POST", "/api/sessions/save") => self.handle_save_session(req.body),
            ("POST", "/api/sessions/copy") => self.handle_copy_session(req.body),
            ("POST", "/api/sessions/rename") => self.handle_rename_session(req.body),
            ("POST", "/api/sessions/delete") => self.handle_delete_session(req.body),
            ("GET", "/api/sessions/import") => self.handle_sessions_import_get(&query),
            ("POST", "/api/sessions/import") => self.handle_sessions_import_post(req.body),
            ("GET", "/api/bookmarks") => self.handle_get_bookmarks(&query),
            ("POST", "/api/bookmarks/save") => self.handle_bookmarks_save(req.body),
            ("POST", "/api/bookmarks/reorder") => self.handle_bookmarks_reorder(req.body),
            ("POST", "/api/bookmarks/delete") => self.handle_bookmarks_delete(req.body),
            ("GET", "/api/workspaces") => self.handle_get_workspaces(),
            ("POST", "/api/workspaces/save") => self.handle_workspaces_save(req.body),
            ("POST", "/api/workspaces/rename") => self.handle_workspaces_rename(req.body),
            ("POST", "/api/workspaces/delete") => self.handle_workspaces_delete(req.body),
            ("GET", "/api/transfers") => self.handle_list_transfers(),
            ("POST", "/api/tabs/local") => self.handle_open_local_tab(req.body),
            ("POST", "/api/tabs/close") => self.handle_tabs_close(req.body),
            ("POST", "/api/tabs/select") => self.handle_tabs_select(req.body),
            ("POST", "/api/local/mkdir") => self.handle_local_mkdir(req.body),
            ("POST", "/api/local/delete") => self.handle_local_delete(req.body),
            ("POST", "/api/local/rename") => self.handle_local_rename(req.body),
            ("POST", "/api/local/copy") => self.handle_local_copy(req.body),
            ("POST", "/api/local/chmod") => self.handle_local_chmod(req.body),
            ("POST", "/api/local/touch") => self.handle_local_touch(req.body),
            ("POST", "/api/local/properties") => self.handle_local_properties(req.body),
            ("POST", "/api/local/checksum") => self.handle_local_checksum(req.body),
            ("POST", "/api/checksum/manifest") => self.handle_checksum_manifest(req.body),
            ("POST", "/api/checksum/verify") => self.handle_checksum_verify(req.body),
            ("POST", "/api/compare-directories") => self.handle_compare_directories(req.body),
            ("POST", "/api/session/prepare-key-install") => self.handle_prepare_key_install(req.body),
            ("POST", "/api/local/search") => self.handle_local_search(req.body),
            ("POST", "/api/local/link") => self.handle_local_link(req.body),
            ("POST", "/api/local/save") => self.handle_local_save(req.body),
            ("POST", "/api/local/drop") => self.handle_local_drop(req.body),
            ("POST", "/api/local/drop-dir") => self.handle_local_drop_dir(req.body),
            ("GET", "/api/logs") => self.handle_logs(),
            ("GET", "/api/cleanup") => self.handle_cleanup_get(),
            ("POST", "/api/cleanup") => self.handle_cleanup_post(req.body),
            ("GET", "/api/shell/pending") => self.handle_shell_pending(),
            ("POST", "/api/shell/dismiss") => self.handle_shell_dismiss(req.body),
            ("GET", "/api/session/url") => self.handle_session_url(&query),
            ("POST", "/api/session/url") => self.handle_session_url_post(req.body),
            ("GET", "/api/remote/transfer/targets") => self.handle_remote_transfer_targets(&query),
            ("POST", "/api/queue/pause") => self.handle_queue_pause(),
            ("POST", "/api/queue/resume") => self.handle_queue_resume(),
            ("POST", "/api/queue/cancel") => self.handle_queue_cancel(req.body),
            ("POST", "/api/queue/clear") => self.handle_queue_clear(),
            ("POST", "/api/queue/retry") => self.handle_queue_retry(req.body),
            ("POST", "/api/queue/priority") => self.handle_queue_priority(req.body),
            ("GET", "/api/desktop/install-script") => self.handle_desktop_install_script("GET", &query, req.body),
            ("POST", "/api/desktop/install-script") => self.handle_desktop_install_script("POST", &query, req.body),
            ("GET", "/api/mosh/install-script") => self.handle_mosh_install_script("GET", Value::Null),
            ("POST", "/api/mosh/install-script") => self.handle_mosh_install_script("POST", req.body),
            // A terminal window reads the model and paints it from here: none
            // of these needs the interpreter or the network, because the shell
            // behind them was opened with the tab's own connection. Opening one
            // does need it, so that stays in the asynchronous entry point.
            ("POST", "/api/terminal/input") => self.terminal_write(req.body),
            ("POST", "/api/terminal/close") => self.terminal_close(req.body),
            ("POST", "/api/terminal/scroll") => self.terminal_scroll(req.body),
            ("GET", "/api/terminal/output") => self.terminal_read(&query),
            ("GET", "/api/terminal/frame") => self.terminal_frame(&query),
            ("GET", "/api/terminal/list") => self.terminal_list(),
            ("POST", "/api/terminal/select") => self.terminal_select(req.body),
            ("GET", "/api/terminal/selection") => self.terminal_selected_text(&query),
            ("GET", "/api/terminal/text") => self.terminal_all_text(&query),
            _ => api_error(404, format!("Unknown endpoint: {method} {raw_path}")),
        }
    }

    pub async fn dispatch_async(&self, req: ApiEnvelope) -> ApiReply {
        let (method, raw_path) = {
            let m = req.method.to_ascii_uppercase();
            let p = req.path.split('?').next().unwrap_or(&req.path).to_string();
            (m, p)
        };
        // The script runner parses lines without touching config or session
        // state and dispatches each line back through `dispatch_async`, where
        // each step acquires its own shared or exclusive `config_activity`
        // permit. Holding a shared permit across the outer runner would
        // deadlock on `vault-unlock`, `vault-lock` and `close-tab`, which need
        // the exclusive permit.
        if let ("POST", "/api/automation/run") = (method.as_str(), raw_path.as_str()) {
            return Box::pin(self.handle_automation_run(req.body)).await;
        }
        // A close must not queue behind the dial it is closing: the dial's
        // dispatch holds a shared config-activity permit until it answers and a
        // close needs the exclusive one, so the wait would last as long as the
        // connection timeout and every other request would queue behind it. The
        // signal is deliberately outside the permit - taking the permit first is
        // what deadlocks it - and the close still runs its full teardown under
        // the permit afterwards, so nothing about what a close is exclusive
        // against changes.
        if method == "POST" && raw_path == "/api/tabs/close" {
            if let Some(tab_id) = tabs::parse_tab_id_value(req.body.get("tab")) {
                self.cancel_dial(tab_id);
                let state = self.state.lock().expect("state mutex");
                if !remote_edit_open_for_tab(&state, tab_id) {
                    if let Some(pending) = state.rdp_pending.get(&tab_id) { pending.cancel.send_replace(true); }
                }
            }
        }
        if method == "POST" && matches!(raw_path.as_str(), "/api/vault/lock" | "/api/vault/retry-lock") {
            let state = self.state.lock().expect("state mutex");
            for pending in state.rdp_pending.values() { pending.cancel.send_replace(true); }
        }
        let _exclusive;
        let _shared;
        if Self::needs_exclusive_config_activity(&req) {
            _exclusive = Some(self.config_activity.write().await);
            _shared = None;
        } else {
            _exclusive = None;
            _shared = Some(self.config_activity.read().await);
        }
        if let Err(error) = self.before_dispatch(&req) { return error; }
        match (method.as_str(), raw_path.as_str()) {
            ("POST", "/api/custom-commands") => self.handle_custom_commands_async(req.body).await,
            ("POST", "/api/tabs/open") => self.open_tab_async(req.body).await,
            ("POST", "/api/tabs/verify") => self.verify_tab_async(req.body).await,
            ("POST", "/api/tabs/reconnect") => self.reconnect_tab_async(req.body).await,
            ("POST", "/api/auto-reconnect/tick") => self.auto_reconnect_tick().await,
            ("POST", "/api/remote/mkdir") => self.mkdir_remote_async(req.body).await,
            ("POST", "/api/remote/properties") => Box::pin(self.remote_properties_async(req.body)).await,
            ("POST", "/api/workspaces/open") => Box::pin(self.open_workspace_async(req.body)).await,
            // These need a live session, so they resolve here rather than in the
            // synchronous table, which only answers local and file-backed calls.
            ("POST", "/api/remote/chmod") => self.chmod_remote_async(req.body).await,
            ("POST", "/api/remote/copy") => self.copy_remote_async(req.body).await,
            ("POST", "/api/remote/touch") => self.touch_remote_async(req.body).await,
            ("POST", "/api/transfer/keepuptodate") => self.keep_up_to_date_async(req.body).await,
            ("POST", "/api/session/copyid") => self.copy_id_async(req.body).await,
            ("POST", "/api/remote/link") => self.link_remote_async(req.body).await,
            ("POST", "/api/remote/checksum") => self.checksum_remote_async(req.body).await,
            ("POST", "/api/remote/search") => self.search_remote_async(req.body).await,
            ("POST", "/api/remote/rename") => self.rename_remote_any_async(req.body).await,
            ("POST", "/api/remote/delete") => self.delete_remote_any_async(req.body).await,
            ("POST", "/api/monitor/sample") => self.monitor_sample_async(req.body).await,
            ("POST", "/api/monitor/test-custom") => self.monitor_test_custom_async(req.body).await,
            ("POST", "/api/session/terminal") => self.open_terminal_async(req.body).await,
            ("POST", "/api/rdp/open") => self.rdp_open(req.body).await,
            ("POST", "/api/rdp/cancel") => self.rdp_cancel(req.body),
            ("POST", "/api/rdp/input") => self.rdp_input(req.body).await,
            ("POST", "/api/rdp/close") => self.rdp_close(req.body).await,
            ("POST", "/api/x2go/open") => self.x2go_open(req.body).await,
            ("POST", "/api/x2go/sessions") => self.x2go_sessions(req.body).await,
            ("POST", "/api/x2go/input") => self.x2go_input(req.body).await,
            ("POST", "/api/x2go/clipboard") => self.x2go_clipboard(req.body).await,
            ("POST", "/api/x2go/suspend") => self.x2go_suspend(req.body).await,
            ("POST", "/api/x2go/terminate") => self.x2go_terminate(req.body).await,
            ("POST", "/api/x2go/close") => self.x2go_close(req.body).await,
            ("POST", "/api/shell/consume") => self.consume_shell_offer_async(req.body).await,
            ("GET", "/api/remote/edit") => self.remote_edit_read_async(&parse_query(req.path.split_once('?').map(|(_, q)| q).unwrap_or(""))).await,
            ("POST", "/api/remote/save") => self.remote_save_async(req.body).await,
            ("POST", "/api/editor/external") => self.open_external_editor_async(req.body).await,
            ("POST", "/api/editor/external/sync") => self.sync_external_editor_async(req.body).await,
            ("POST", "/api/editor/external/close") => self.close_external_editor_async(req.body).await,
            ("POST", "/api/command/exec") => Box::pin(self.exec_cli_command_async(req.body)).await,
            ("POST", "/api/sync/preview") => Box::pin(self.sync_preview_async(req.body)).await,
            ("POST", "/api/sync/run") => Box::pin(self.sync_run_async(req.body)).await,
            ("POST", "/api/transfer/drop") => self.handle_transfer_drop(req.body).await,
            ("POST", "/api/transfer/drop-dir") => self.handle_transfer_drop_dir(req.body).await,
            ("POST", "/api/uploads/recovery/list") => self.upload_recovery_async(req.body, "list").await,
            ("POST", "/api/uploads/recovery/reconcile") => self.upload_recovery_async(req.body, "reconcile").await,
            ("POST", "/api/uploads/recovery/retire") => self.upload_recovery_async(req.body, "retire").await,
            ("POST", "/api/transfer/upload") => self.queue_transfer_async(req.body, true, false).await,
            ("POST", "/api/transfer/conflict-decision") => self.handle_conflict_decision(req.body).await,
            ("POST", "/api/transfer/download") => self.queue_transfer_async(req.body, false, false).await,
            ("POST", "/api/transfer/move") => {
                let upload = match req.body.get("direction").and_then(Value::as_str) {
                    Some("upload") => true, Some("download") => false,
                    _ => return api_error(400, "Invalid move direction"),
                };
                self.queue_transfer_async(req.body, upload, true).await
            }
            ("GET", "/api/remote/list") => self.list_remote_async(&req.path).await,
            ("POST", "/api/remote/transfer") => self.remote_transfer_async(req.body).await,
            ("POST", "/api/desktop/check") => self.handle_desktop_check_async(req.body).await,
            ("POST", "/api/desktop/install") => self.handle_desktop_install_async(req.body).await,
            ("POST", "/api/mosh/check") => self.handle_mosh_check_async(req.body).await,
            ("POST", "/api/s3/versions") => self.s3_list_versions_async(req.body).await,
            ("POST", "/api/s3/version-download") => self.s3_version_download_async(req.body).await,
            ("POST", "/api/s3/version-delete") => self.s3_version_delete_async(req.body).await,
            ("POST", "/api/s3/version-restore") => self.s3_version_restore_async(req.body).await,
            ("POST", "/api/dav/lock") => self.dav_lock_async(req.body).await,
            ("POST", "/api/dav/unlock") => self.dav_unlock_async(req.body).await,
            ("POST", "/api/dav/property") => self.dav_property_async(req.body).await,
            ("POST", "/api/dav/etag") => self.dav_etag_async(req.body).await,
            _ => self.dispatch_local(req),
        }
    }

}
