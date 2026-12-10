//! Pure-Rust GitHub Actions workflow loader and `${{ ... }}` expression grammar
//! validator (`check-workflow-load`).
//!
//! Replaces `tools/check_workflow_load.js` and the separate `tools/workflow-lint`
//! npm/WASM subproject so the pull-request lane validates workflow YAML structure,
//! job/step schema, `needs:` references/cycles, bare `if:` expressions, and all
//! `${{ ... }}` expressions (including inside `run: |` shell comments) with zero
//! Node.js dependency.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowFinding {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub kind: &'static str,
    pub message: String,
}

const TOP_LEVEL_KEYS: &[&str] = &[
    "name",
    "run-name",
    "on",
    "permissions",
    "env",
    "defaults",
    "concurrency",
    "jobs",
];

const JOB_KEYS: &[&str] = &[
    "name",
    "permissions",
    "needs",
    "if",
    "runs-on",
    "environment",
    "concurrency",
    "outputs",
    "env",
    "defaults",
    "steps",
    "timeout-minutes",
    "strategy",
    "continue-on-error",
    "container",
    "services",
    "uses",
    "with",
    "secrets",
];

const STEP_KEYS: &[&str] = &[
    "id",
    "if",
    "name",
    "uses",
    "run",
    "working-directory",
    "shell",
    "with",
    "env",
    "continue-on-error",
    "timeout-minutes",
];

const VALID_SHELLS: &[&str] = &["bash", "pwsh", "python", "sh", "cmd", "powershell"];

const EXPRESSION_CONTEXTS: &[&str] = &[
    "github", "env", "vars", "job", "jobs", "steps", "runner", "secrets", "strategy", "matrix",
    "needs", "inputs",
];

fn builtin_function_arity(name: &str) -> Option<(usize, usize)> {
    match name.to_ascii_lowercase().as_str() {
        "success" | "always" | "cancelled" | "failure" => Some((0, 0)),
        "tojson" | "fromjson" => Some((1, 1)),
        "join" => Some((1, 2)),
        "contains" | "startswith" | "endswith" => Some((2, 2)),
        "format" | "hashfiles" => Some((1, 255)),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
enum TokKind {
    Ident(String),
    Number,
    Str,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Dot,
    Star,
    Bang,
    Comma,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: TokKind,
    offset: usize,
}

fn tokenize_expression(expr: &str) -> Result<Vec<Tok>, (usize, String)> {
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        match b {
            b'(' => {
                out.push(Tok { kind: TokKind::LParen, offset: start });
                i += 1;
            }
            b')' => {
                out.push(Tok { kind: TokKind::RParen, offset: start });
                i += 1;
            }
            b'[' => {
                out.push(Tok { kind: TokKind::LBracket, offset: start });
                i += 1;
            }
            b']' => {
                out.push(Tok { kind: TokKind::RBracket, offset: start });
                i += 1;
            }
            b'.' => {
                out.push(Tok { kind: TokKind::Dot, offset: start });
                i += 1;
            }
            b'*' => {
                out.push(Tok { kind: TokKind::Star, offset: start });
                i += 1;
            }
            b',' => {
                out.push(Tok { kind: TokKind::Comma, offset: start });
                i += 1;
            }
            b'!' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Tok { kind: TokKind::NotEq, offset: start });
                    i += 2;
                } else {
                    out.push(Tok { kind: TokKind::Bang, offset: start });
                    i += 1;
                }
            }
            b'=' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Tok { kind: TokKind::EqEq, offset: start });
                    i += 2;
                } else {
                    return Err((start, "unexpected '=' in expression; use '==' for equality".into()));
                }
            }
            b'<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Tok { kind: TokKind::Le, offset: start });
                    i += 2;
                } else {
                    out.push(Tok { kind: TokKind::Lt, offset: start });
                    i += 1;
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Tok { kind: TokKind::Ge, offset: start });
                    i += 2;
                } else {
                    out.push(Tok { kind: TokKind::Gt, offset: start });
                    i += 1;
                }
            }
            b'&' => {
                if bytes.get(i + 1) == Some(&b'&') {
                    out.push(Tok { kind: TokKind::AndAnd, offset: start });
                    i += 2;
                } else {
                    return Err((start, "unexpected '&' in expression; expected '&&'".into()));
                }
            }
            b'|' => {
                if bytes.get(i + 1) == Some(&b'|') {
                    out.push(Tok { kind: TokKind::OrOr, offset: start });
                    i += 2;
                } else {
                    return Err((start, "unexpected '|' in expression; expected '||'".into()));
                }
            }
            b'"' => {
                return Err((
                    start,
                    "double-quoted string is not valid in GitHub Actions expressions; use single quotes".into(),
                ));
            }
            b'\'' => {
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                        } else {
                            i += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                if !closed {
                    return Err((start, "unterminated single-quoted string in expression".into()));
                }
                out.push(Tok { kind: TokKind::Str, offset: start });
            }
            b'-' | b'0'..=b'9' => {
                if b == b'-' && !bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    return Err((start, "unexpected '-' in expression".into()));
                }
                i += 1;
                if b == b'0' && matches!(bytes.get(i), Some(b'x' | b'X')) {
                    i += 1;
                    let hex_start = i;
                    while bytes.get(i).is_some_and(u8::is_ascii_hexdigit) {
                        i += 1;
                    }
                    if i == hex_start {
                        return Err((start, "invalid hex number literal in expression".into()));
                    }
                } else {
                    while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                    if bytes.get(i) == Some(&b'.')
                        && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
                    {
                        i += 1;
                        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                    }
                    if matches!(bytes.get(i), Some(b'e' | b'E')) {
                        i += 1;
                        if matches!(bytes.get(i), Some(b'+' | b'-')) {
                            i += 1;
                        }
                        let exp_start = i;
                        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
                            i += 1;
                        }
                        if i == exp_start {
                            return Err((start, "invalid exponent in number literal".into()));
                        }
                    }
                }
                out.push(Tok { kind: TokKind::Number, offset: start });
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                i += 1;
                while let Some(&nc) = bytes.get(i) {
                    if nc.is_ascii_alphanumeric() || nc == b'_' || nc == b'-' {
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push(Tok {
                    kind: TokKind::Ident(expr[start..i].to_string()),
                    offset: start,
                });
            }
            other => {
                return Err((
                    start,
                    format!("unexpected character {:?} in expression", other as char),
                ));
            }
        }
    }
    Ok(out)
}

struct ExprParser<'a> {
    tokens: &'a [Tok],
    pos: usize,
    end_offset: usize,
    allowed_needs: Option<&'a BTreeSet<String>>,
}

impl<'a> ExprParser<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<&'a Tok> {
        let t = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn cur_offset(&self) -> usize {
        self.peek().map(|t| t.offset).unwrap_or(self.end_offset)
    }

    fn parse_full(&mut self) -> Result<(), (usize, String)> {
        if self.tokens.is_empty() {
            return Err((
                0,
                "unexpected end of input while parsing expression: expecting \"IDENT\"".into(),
            ));
        }
        self.parse_or()?;
        if let Some(extra) = self.peek() {
            return Err((
                extra.offset,
                format!("unexpected token {:?} in expression", extra.kind),
            ));
        }
        Ok(())
    }

    fn parse_or(&mut self) -> Result<(), (usize, String)> {
        self.parse_and()?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::OrOr)) {
            self.bump();
            self.parse_and()?;
        }
        Ok(())
    }

    fn parse_and(&mut self) -> Result<(), (usize, String)> {
        self.parse_equality()?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::AndAnd)) {
            self.bump();
            self.parse_equality()?;
        }
        Ok(())
    }

    fn parse_equality(&mut self) -> Result<(), (usize, String)> {
        self.parse_comparison()?;
        while matches!(
            self.peek().map(|t| &t.kind),
            Some(TokKind::EqEq | TokKind::NotEq)
        ) {
            self.bump();
            self.parse_comparison()?;
        }
        Ok(())
    }

    fn parse_comparison(&mut self) -> Result<(), (usize, String)> {
        self.parse_unary()?;
        while matches!(
            self.peek().map(|t| &t.kind),
            Some(TokKind::Lt | TokKind::Le | TokKind::Gt | TokKind::Ge)
        ) {
            self.bump();
            self.parse_unary()?;
        }
        Ok(())
    }

    fn parse_unary(&mut self) -> Result<(), (usize, String)> {
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::Bang)) {
            self.bump();
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<(), (usize, String)> {
        let root_ident = self.parse_primary()?;
        let mut first_prop = true;
        loop {
            match self.peek().map(|t| &t.kind) {
                Some(TokKind::Dot) => {
                    self.bump();
                    match self.bump() {
                        Some(Tok { kind: TokKind::Star, .. }) => {}
                        Some(Tok { kind: TokKind::Ident(prop), offset }) => {
                            if first_prop && root_ident.as_deref() == Some("needs") {
                                if let Some(allowed) = self.allowed_needs {
                                    if !allowed.contains(prop) {
                                        return Err((
                                            *offset,
                                            format!(
                                                "job output 'needs.{prop}' is not declared in this job's 'needs'"
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                        _ => {
                            return Err((
                                self.cur_offset(),
                                "unexpected token after '.'; expecting \"IDENT\" or '*'".into(),
                            ));
                        }
                    }
                    first_prop = false;
                }
                Some(TokKind::LBracket) => {
                    let open = self.bump().unwrap().offset;
                    self.parse_or()?;
                    if !matches!(self.peek().map(|t| &t.kind), Some(TokKind::RBracket)) {
                        return Err((open, "unclosed '[' in expression".into()));
                    }
                    self.bump();
                    first_prop = false;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn parse_primary(&mut self) -> Result<Option<String>, (usize, String)> {
        let Some(tok) = self.bump() else {
            return Err((
                self.end_offset,
                "unexpected end of input while parsing expression: expecting \"IDENT\"".into(),
            ));
        };
        match &tok.kind {
            TokKind::Number | TokKind::Str => Ok(None),
            TokKind::LParen => {
                let open = tok.offset;
                self.parse_or()?;
                if !matches!(self.peek().map(|t| &t.kind), Some(TokKind::RParen)) {
                    return Err((open, "unclosed '(' in expression".into()));
                }
                self.bump();
                Ok(None)
            }
            TokKind::Ident(name) => {
                if name == "true" || name == "false" || name == "null" {
                    return Ok(None);
                }
                if matches!(self.peek().map(|t| &t.kind), Some(TokKind::LParen)) {
                    let call_open = self.bump().unwrap().offset;
                    let mut argc = 0usize;
                    if !matches!(self.peek().map(|t| &t.kind), Some(TokKind::RParen)) {
                        loop {
                            self.parse_or()?;
                            argc += 1;
                            if matches!(self.peek().map(|t| &t.kind), Some(TokKind::Comma)) {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    if !matches!(self.peek().map(|t| &t.kind), Some(TokKind::RParen)) {
                        return Err((call_open, format!("unclosed '(' in call to '{name}'")));
                    }
                    self.bump();
                    let Some((min_args, max_args)) = builtin_function_arity(name) else {
                        return Err((
                            tok.offset,
                            format!("unknown function '{name}' in workflow expression"),
                        ));
                    };
                    if argc < min_args || argc > max_args {
                        return Err((
                            tok.offset,
                            format!(
                                "function '{name}' expects {min_args}..={max_args} argument(s), got {argc}"
                            ),
                        ));
                    }
                    Ok(None)
                } else {
                    if !EXPRESSION_CONTEXTS.contains(&name.as_str()) {
                        return Err((
                            tok.offset,
                            format!("unknown named value '{name}' in workflow expression"),
                        ));
                    }
                    Ok(Some(name.clone()))
                }
            }
            other => Err((
                tok.offset,
                format!("unexpected token {other:?}; expecting \"IDENT\""),
            )),
        }
    }
}

pub fn validate_expression(
    expr: &str,
    allowed_needs: Option<&BTreeSet<String>>,
) -> Result<(), (usize, String)> {
    let tokens = tokenize_expression(expr)?;
    let mut parser = ExprParser {
        tokens: &tokens,
        pos: 0,
        end_offset: expr.len(),
        allowed_needs,
    };
    parser.parse_full()
}

fn byte_offset_to_line_col(text: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(text.len());
    let prefix = &text[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let last_nl = prefix.rfind('\n').map(|p| p + 1).unwrap_or(0);
    let col = clamped - last_nl + 1;
    (line, col)
}

fn strip_yaml_comment_outside_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            if b == b'\'' {
                in_single = true;
            } else if b == b'"' {
                in_double = true;
            } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                return &line[..i];
            }
        }
        i += 1;
    }
    line
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'");
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn parse_inline_list(raw: &str) -> Option<Vec<String>> {
    let s = raw.trim();
    if s.starts_with('[') && s.ends_with(']') {
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Some(Vec::new());
        }
        return Some(
            inner
                .split(',')
                .map(|item| unquote_yaml_scalar(item.trim()))
                .filter(|item| !item.is_empty())
                .collect(),
        );
    }
    None
}

#[derive(Default)]
struct JobInfo {
    line: usize,
    has_runs_on: bool,
    has_uses: bool,
    has_steps: bool,
    needs: BTreeSet<String>,
    if_exprs: Vec<(usize, usize, String)>,
    body_start_byte: usize,
    body_end_byte: usize,
}

/// Lint one GitHub Actions workflow YAML file and return all fatal findings.
pub fn lint_workflow_text(filename: &str, text: &str) -> Vec<WorkflowFinding> {
    let mut findings = Vec::new();
    let lines: Vec<&str> = text.split('\n').collect();

    // Compute starting byte offset of each 0-indexed line.
    let mut line_offsets = Vec::with_capacity(lines.len());
    let mut acc = 0usize;
    for l in &lines {
        line_offsets.push(acc);
        acc += l.len() + 1;
    }

    let mut top_seen: BTreeSet<String> = BTreeSet::new();
    let mut in_block_scalar: Option<usize> = None; // minimum indent of block scalar parent + 1
    let mut in_jobs = false;
    let mut jobs_indent = 0usize;
    let mut current_job: Option<String> = None;
    let mut job_indent: Option<usize> = None;
    let mut job_keys_seen: BTreeSet<String> = BTreeSet::new();
    let mut jobs: BTreeMap<String, JobInfo> = BTreeMap::new();

    let mut in_needs_list = false;
    let mut needs_indent = 0usize;
    let mut in_steps = false;
    let mut steps_key_indent = 0usize;
    let mut step_item_indent: Option<usize> = None;
    let mut current_step_line: Option<usize> = None;
    let mut current_step_keys: BTreeSet<String> = BTreeSet::new();

    let flush_step = |step_line: &mut Option<usize>,
                      step_keys: &mut BTreeSet<String>,
                      out: &mut Vec<WorkflowFinding>| {
        if let Some(sl) = step_line.take() {
            let has_uses = step_keys.contains("uses");
            let has_run = step_keys.contains("run");
            if has_uses && has_run {
                out.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: sl,
                    column: 1,
                    kind: "syntax-check",
                    message: "step cannot specify both 'uses' and 'run'".into(),
                });
            } else if !has_uses && !has_run {
                out.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: sl,
                    column: 1,
                    kind: "syntax-check",
                    message: "step must specify either 'uses' or 'run'".into(),
                });
            }
            step_keys.clear();
        }
    };

    for (idx, &raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if let Some(parent_indent) = in_block_scalar {
            if line.trim().is_empty() {
                continue;
            }
            let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
            if leading_spaces > parent_indent {
                continue;
            }
            in_block_scalar = None;
        }

        // Outside block scalars, leading tab indentation is invalid YAML.
        let ws_prefix: String = line.chars().take_while(|c| c.is_whitespace()).collect();
        if ws_prefix.contains('\t') {
            findings.push(WorkflowFinding {
                file: filename.to_string(),
                line: line_no,
                column: ws_prefix.find('\t').unwrap_or(0) + 1,
                kind: "syntax-check",
                message: "tab character is not allowed in YAML indentation".into(),
            });
            continue;
        }

        let uncommented = strip_yaml_comment_outside_quotes(line);
        if uncommented.trim().is_empty() {
            continue;
        }
        let indent = uncommented.bytes().take_while(|&b| b == b' ').count();
        let trimmed = uncommented.trim();

        // Close `needs:` sequence when indentation drops back.
        if in_needs_list && indent <= needs_indent && !trimmed.starts_with('-') {
            in_needs_list = false;
        }

        // Close `steps:` block when indentation drops back to or left of `steps:`.
        if in_steps && indent <= steps_key_indent && !trimmed.starts_with('-') {
            flush_step(&mut current_step_line, &mut current_step_keys, &mut findings);
            in_steps = false;
            step_item_indent = None;
        }

        // Top-level mapping key (`indent == 0`).
        if indent == 0 {
            flush_step(&mut current_step_line, &mut current_step_keys, &mut findings);
            if let Some(prev_job) = current_job.take() {
                if let Some(j) = jobs.get_mut(&prev_job) {
                    j.body_end_byte = line_offsets[idx];
                }
            }
            in_jobs = false;
            job_indent = None;
            in_steps = false;
            in_needs_list = false;

            let Some((raw_key, raw_rest)) = trimmed.split_once(':') else {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: line_no,
                    column: 1,
                    kind: "syntax-check",
                    message: format!("expected top-level mapping key, got {trimmed:?}"),
                });
                continue;
            };
            let key = unquote_yaml_scalar(raw_key);
            if !TOP_LEVEL_KEYS.contains(&key.as_str()) {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: line_no,
                    column: 1,
                    kind: "syntax-check",
                    message: format!("unknown top-level workflow key '{key}'"),
                });
            }
            if !top_seen.insert(key.clone()) {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: line_no,
                    column: 1,
                    kind: "syntax-check",
                    message: format!("duplicate top-level workflow key '{key}'"),
                });
            }
            if key == "jobs" {
                in_jobs = true;
                jobs_indent = 0;
            }
            let val = raw_rest.trim();
            if val.starts_with('|') || val.starts_with('>') {
                in_block_scalar = Some(indent);
            }
            continue;
        }

        if !in_jobs {
            if let Some((_, raw_rest)) = trimmed.split_once(':') {
                let val = raw_rest.trim();
                if val.starts_with('|') || val.starts_with('>') {
                    in_block_scalar = Some(indent);
                }
            }
            continue;
        }

        // Inside `jobs:`: detect job ID headers.
        if job_indent.is_none() && indent > jobs_indent && !trimmed.starts_with('-') {
            job_indent = Some(indent);
        }
        if Some(indent) == job_indent && !trimmed.starts_with('-') {
            flush_step(&mut current_step_line, &mut current_step_keys, &mut findings);
            in_steps = false;
            step_item_indent = None;
            in_needs_list = false;
            if let Some(prev_job) = current_job.take() {
                if let Some(j) = jobs.get_mut(&prev_job) {
                    j.body_end_byte = line_offsets[idx];
                }
            }
            let Some((raw_job_id, _)) = trimmed.split_once(':') else {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: line_no,
                    column: indent + 1,
                    kind: "syntax-check",
                    message: format!("invalid job declaration: {trimmed:?}"),
                });
                continue;
            };
            let job_id = unquote_yaml_scalar(raw_job_id);
            if jobs.contains_key(&job_id) {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: line_no,
                    column: indent + 1,
                    kind: "syntax-check",
                    message: format!("duplicate job id '{job_id}'"),
                });
            }
            jobs.insert(
                job_id.clone(),
                JobInfo {
                    line: line_no,
                    body_start_byte: line_offsets[idx],
                    body_end_byte: text.len(),
                    ..Default::default()
                },
            );
            current_job = Some(job_id);
            job_keys_seen.clear();
            continue;
        }

        let Some(job_name) = current_job.clone() else {
            continue;
        };

        // Sequence item under `needs:`.
        if in_needs_list && trimmed.starts_with('-') {
            let dep = unquote_yaml_scalar(trimmed.trim_start_matches('-').trim());
            if !dep.is_empty() {
                if let Some(j) = jobs.get_mut(&job_name) {
                    j.needs.insert(dep);
                }
            }
            continue;
        }

        // Inside `steps:`.
        if in_steps {
            if let Some(after_dash) = trimmed.strip_prefix('-') {
                if step_item_indent.is_none() || Some(indent) == step_item_indent {
                    step_item_indent = Some(indent);
                    flush_step(&mut current_step_line, &mut current_step_keys, &mut findings);
                    current_step_line = Some(line_no);
                    let rest = after_dash.trim();
                    if let Some((k_raw, v_raw)) = rest.split_once(':') {
                        let k = unquote_yaml_scalar(k_raw);
                        if !STEP_KEYS.contains(&k.as_str()) {
                            findings.push(WorkflowFinding {
                                file: filename.to_string(),
                                line: line_no,
                                column: indent + 3,
                                kind: "syntax-check",
                                message: format!("unknown step key '{k}'"),
                            });
                        }
                        current_step_keys.insert(k.clone());
                        let v = v_raw.trim();
                        if k == "shell" && !v.is_empty() && !v.contains("${{") {
                            let sh = unquote_yaml_scalar(v);
                            let sh_head = sh.split_whitespace().next().unwrap_or("");
                            if !VALID_SHELLS.contains(&sh_head) {
                                findings.push(WorkflowFinding {
                                    file: filename.to_string(),
                                    line: line_no,
                                    column: indent + 3,
                                    kind: "syntax-check",
                                    message: format!("unknown step shell '{sh_head}'"),
                                });
                            }
                        }
                        if k == "if" && !v.is_empty() && !v.contains("${{") && !v.starts_with('|') && !v.starts_with('>') {
                            if let Some(j) = jobs.get_mut(&job_name) {
                                j.if_exprs.push((line_no, indent + 3, unquote_yaml_scalar(v)));
                            }
                        }
                        if v.starts_with('|') || v.starts_with('>') {
                            in_block_scalar = Some(indent + 1);
                        }
                    }
                    continue;
                }
            }
            if let Some(si) = step_item_indent {
                // Direct key of the current step item (not nested inside `with:` or `env:`).
                if indent == si + 2 {
                    if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
                        let k = unquote_yaml_scalar(k_raw);
                        if !STEP_KEYS.contains(&k.as_str()) {
                            findings.push(WorkflowFinding {
                                file: filename.to_string(),
                                line: line_no,
                                column: indent + 1,
                                kind: "syntax-check",
                                message: format!("unknown step key '{k}'"),
                            });
                        }
                        if !current_step_keys.insert(k.clone()) {
                            findings.push(WorkflowFinding {
                                file: filename.to_string(),
                                line: line_no,
                                column: indent + 1,
                                kind: "syntax-check",
                                message: format!("duplicate step key '{k}'"),
                            });
                        }
                        let v = v_raw.trim();
                        if k == "shell" && !v.is_empty() && !v.contains("${{") {
                            let sh = unquote_yaml_scalar(v);
                            let sh_head = sh.split_whitespace().next().unwrap_or("");
                            if !VALID_SHELLS.contains(&sh_head) {
                                findings.push(WorkflowFinding {
                                    file: filename.to_string(),
                                    line: line_no,
                                    column: indent + 1,
                                    kind: "syntax-check",
                                    message: format!("unknown step shell '{sh_head}'"),
                                });
                            }
                        }
                        if k == "if" && !v.is_empty() && !v.contains("${{") && !v.starts_with('|') && !v.starts_with('>') {
                            if let Some(j) = jobs.get_mut(&job_name) {
                                j.if_exprs.push((line_no, indent + 1, unquote_yaml_scalar(v)));
                            }
                        }
                        if v.starts_with('|') || v.starts_with('>') {
                            in_block_scalar = Some(indent);
                        }
                    }
                    continue;
                }
            }
            if let Some((_, v_raw)) = trimmed.split_once(':') {
                let v = v_raw.trim();
                if v.starts_with('|') || v.starts_with('>') {
                    in_block_scalar = Some(indent);
                }
            }
            continue;
        }

        // Direct key of the current job (`indent == job_indent + 2`).
        if Some(indent) == job_indent.map(|ji| ji + 2) && !trimmed.starts_with('-') {
            if let Some((k_raw, v_raw)) = trimmed.split_once(':') {
                let k = unquote_yaml_scalar(k_raw);
                if !JOB_KEYS.contains(&k.as_str()) {
                    findings.push(WorkflowFinding {
                        file: filename.to_string(),
                        line: line_no,
                        column: indent + 1,
                        kind: "syntax-check",
                        message: format!("unknown job key '{k}' in job '{job_name}'"),
                    });
                }
                if !job_keys_seen.insert(k.clone()) {
                    findings.push(WorkflowFinding {
                        file: filename.to_string(),
                        line: line_no,
                        column: indent + 1,
                        kind: "syntax-check",
                        message: format!("duplicate job key '{k}' in job '{job_name}'"),
                    });
                }
                let v = v_raw.trim();
                if let Some(j) = jobs.get_mut(&job_name) {
                    match k.as_str() {
                        "runs-on" => j.has_runs_on = true,
                        "uses" => j.has_uses = true,
                        "steps" => {
                            j.has_steps = true;
                            in_steps = true;
                            steps_key_indent = indent;
                        }
                        "needs" => {
                            if v.is_empty() {
                                in_needs_list = true;
                                needs_indent = indent;
                            } else if let Some(items) = parse_inline_list(v) {
                                for dep in items {
                                    j.needs.insert(dep);
                                }
                            } else {
                                j.needs.insert(unquote_yaml_scalar(v));
                            }
                        }
                        "if" if !v.is_empty() && !v.contains("${{") && !v.starts_with('|') && !v.starts_with('>') => {
                            j.if_exprs.push((line_no, indent + 1, unquote_yaml_scalar(v)));
                        }
                        _ => {}
                    }
                }
                if v.starts_with('|') || v.starts_with('>') {
                    in_block_scalar = Some(indent);
                }
            }
            continue;
        }

        if let Some((_, v_raw)) = trimmed.split_once(':') {
            let v = v_raw.trim();
            if v.starts_with('|') || v.starts_with('>') {
                in_block_scalar = Some(indent);
            }
        }
    }

    flush_step(&mut current_step_line, &mut current_step_keys, &mut findings);

    if !top_seen.contains("on") {
        findings.push(WorkflowFinding {
            file: filename.to_string(),
            line: 1,
            column: 1,
            kind: "syntax-check",
            message: "workflow is missing required top-level 'on' trigger".into(),
        });
    }
    if !top_seen.contains("jobs") || jobs.is_empty() {
        findings.push(WorkflowFinding {
            file: filename.to_string(),
            line: 1,
            column: 1,
            kind: "syntax-check",
            message: "workflow must declare at least one job under 'jobs'".into(),
        });
    }

    let known_jobs: BTreeSet<String> = jobs.keys().cloned().collect();
    for (name, info) in &jobs {
        if !info.has_runs_on && !info.has_uses {
            findings.push(WorkflowFinding {
                file: filename.to_string(),
                line: info.line,
                column: 3,
                kind: "syntax-check",
                message: format!("job '{name}' must specify 'runs-on' or 'uses'"),
            });
        }
        if info.has_runs_on && !info.has_steps {
            findings.push(WorkflowFinding {
                file: filename.to_string(),
                line: info.line,
                column: 3,
                kind: "syntax-check",
                message: format!("job '{name}' with 'runs-on' must define 'steps'"),
            });
        }
        for dep in &info.needs {
            if dep == name {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: info.line,
                    column: 3,
                    kind: "job-needs",
                    message: format!("job '{name}' cannot depend on itself in 'needs'"),
                });
            } else if !known_jobs.contains(dep) {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: info.line,
                    column: 3,
                    kind: "job-needs",
                    message: format!("job '{name}' needs unknown job '{dep}'"),
                });
            }
        }
        for (if_line, if_col, expr) in &info.if_exprs {
            if let Err((_, msg)) = validate_expression(expr, Some(&info.needs)) {
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: *if_line,
                    column: *if_col,
                    kind: "expression",
                    message: msg,
                });
            }
        }
    }

    // Scan every `${{ ... }}` occurrence across the file (excluding pure `#` YAML
    // comment lines outside block scalars, while INCLUDING everything inside
    // block scalars like `run: |` where GitHub's expression engine expands `${{`
    // even inside shell comments!).
    let mut scan_ranges: Vec<(usize, usize)> = Vec::new();
    let mut in_scalar: Option<usize> = None;
    for (idx, &raw_line) in lines.iter().enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let start = line_offsets[idx];
        if let Some(p_indent) = in_scalar {
            if line.trim().is_empty() {
                continue;
            }
            let sp = line.bytes().take_while(|&b| b == b' ').count();
            if sp > p_indent {
                scan_ranges.push((start, start + line.len()));
                continue;
            }
            in_scalar = None;
        }
        let uncommented = strip_yaml_comment_outside_quotes(line);
        if !uncommented.trim().is_empty() {
            scan_ranges.push((start, start + uncommented.len()));
            let indent = uncommented.bytes().take_while(|&b| b == b' ').count();
            if let Some((_, v_raw)) = uncommented.trim().split_once(':') {
                let v = v_raw.trim();
                if v.starts_with('|') || v.starts_with('>') {
                    in_scalar = Some(indent);
                }
            }
        }
    }

    for (range_start, range_end) in scan_ranges {
        let slice = &text[range_start..range_end];
        let mut search = 0usize;
        while let Some(rel_open) = slice[search..].find("${{") {
            let abs_open = range_start + search + rel_open;
            let expr_start = search + rel_open + 3;
            let Some(rel_close) = find_expression_close(&slice[expr_start..]) else {
                let (ln, col) = byte_offset_to_line_col(text, abs_open);
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: ln,
                    column: col,
                    kind: "expression",
                    message: "unterminated '${{' expression".into(),
                });
                break;
            };
            let expr_body = &slice[expr_start..expr_start + rel_close];
            let owning_needs = jobs
                .values()
                .find(|j| abs_open >= j.body_start_byte && abs_open < j.body_end_byte)
                .map(|j| &j.needs);
            if let Err((err_off, msg)) = validate_expression(expr_body, owning_needs) {
                let (ln, col) = byte_offset_to_line_col(text, abs_open + 3 + err_off);
                findings.push(WorkflowFinding {
                    file: filename.to_string(),
                    line: ln,
                    column: col,
                    kind: "expression",
                    message: msg,
                });
            }
            search = expr_start + rel_close + 2;
        }
    }

    findings
}

fn find_expression_close(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if in_single {
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if bytes[i] == b'\'' {
            in_single = true;
        } else if bytes[i] == b'}' && bytes.get(i + 1) == Some(&b'}') {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn check_workflows_dir(root: &Path) -> Result<(usize, Vec<WorkflowFinding>), String> {
    let dir = root.join(".github").join("workflows");
    let entries = std::fs::read_dir(&dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    let mut files: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.ends_with(".yml"))
        .collect();
    files.sort();
    if files.is_empty() {
        return Err(format!("no workflow files under {}", dir.display()));
    }
    let mut all_findings = Vec::new();
    for name in &files {
        let path = dir.join(name);
        let text = crate::read_text_lf(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        all_findings.extend(lint_workflow_text(name, &text));
    }
    Ok((files.len(), all_findings))
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let root = match args.first() {
        Some(arg) if arg != "--help" && arg != "-h" => Path::new(arg).to_path_buf(),
        Some(_) => {
            println!("Usage: cargo xtask check-workflow-load [repository-root]");
            return Ok(());
        }
        None => crate::repo_root(),
    };
    let (count, findings) = check_workflows_dir(&root)?;
    for f in &findings {
        println!("FAIL {}:{}:{} [{}] {}", f.file, f.line, f.column, f.kind, f.message);
    }
    if !findings.is_empty() {
        let msg = format!(
            "{} workflow finding(s) in {count} workflow file(s); the lane fails",
            findings.len()
        );
        println!("{msg}");
        return Err(msg);
    }
    println!(
        "workflow-load read {count} workflow file(s); none has a finding that keeps it from loading"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repository_workflows_pass_without_findings() {
        let (count, findings) = check_workflows_dir(&crate::repo_root()).unwrap();
        assert!(count >= 6);
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn empty_expression_inside_run_shell_comment_fails_with_line_and_kind() {
        let broken = "name: Broken\non:\n  push:\njobs:\n  b:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: |\n          # a ${{ }} in a comment\n          echo hi\n";
        let findings = lint_workflow_text("broken.yml", broken);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].file, "broken.yml");
        assert_eq!(findings[0].line, 9);
        assert_eq!(findings[0].kind, "expression");
        assert!(findings[0].message.contains("expecting \"IDENT\""), "{}", findings[0].message);
    }

    #[test]
    fn catches_unterminated_expressions_unknown_contexts_bad_arity_and_unknown_needs() {
        let bad = "name: Bad\non: push\njobs:\n  a:\n    needs: ghost\n    runs-on: ubuntu-24.04\n    if: bogus.value == \"double\"\n    steps:\n      - run: echo ${{ hashFiles() }} ${{ needs.ghost.outputs.x }}\n      - uses: actions/checkout@v7\n        run: echo both\n";
        let findings = lint_workflow_text("bad.yml", bad);
        assert!(findings.iter().any(|f| f.kind == "job-needs" && f.message.contains("ghost")));
        assert!(findings.iter().any(|f| f.kind == "expression" && f.message.contains("double-quoted")));
        assert!(findings.iter().any(|f| f.kind == "expression" && f.message.contains("hashFiles")));
        assert!(findings.iter().any(|f| f.kind == "syntax-check" && f.message.contains("both 'uses' and 'run'")));
    }
}
