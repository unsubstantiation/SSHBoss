//! A vocabulary above the routes.
//!
//! The channel dispatches envelopes. Every script written against it therefore
//! had to know a method, a path and the body shape of the route it wanted, and
//! the named actions the channel documents were a table in a markdown file -
//! useful to a reader, invisible to the runtime. This module is the resolver that
//! table described: one line of a script in, one envelope out.
//!
//! The line is the shape the rest of the program already tokenizes - the action
//! name, then `key=value` arguments:
//!
//! ```text
//! status
//! open-tab session='{"protocol":"dav","host":"127.0.0.1","port":8080}'
//! list-remote tab=7 path=/photos
//! vault-unlock password='a passphrase with spaces'
//! ```
//!
//! A `GET` action turns its arguments into the query string, so `path=/a b`
//! arrives as `path=%2Fa%20b`; a `POST` action turns them into the JSON body.
//! Values are typed the way a script author expects: `true`, `false` and `null`
//! are those values, an integer is a number, a quoted JSON object or array is
//! passed through (single-quote it, so its own quotes survive tokenizing), and
//! anything else is a string.
//!
//! Nothing here adds privilege. A line resolves to a route in the local API and
//! is dispatched exactly where the page's own request goes, so every guard the
//! route carries - vault lock, scope binding, overwrite confirmation, the granted
//! folder refusals - applies unchanged, and a name outside this list cannot be
//! invented into a route that does not exist.

use serde_json::{json, Map, Value};
use sshboss_types::ApiEnvelope;

/// One named action: what a script writes, and the route it performs.
#[derive(Debug)]
pub struct Action {
    pub name: &'static str,
    pub method: &'static str,
    pub path: &'static str,
}

impl Action {
    const fn new(name: &'static str, method: &'static str, path: &'static str) -> Self {
        Action { name, method, path }
    }
}

/// The actions a script may name. `docs/automation-channel.md` documents them and
/// `crates/sshboss-xtask/tests/automation_actions.rs` fails if the two lists disagree, in
/// either direction, or if a route here stops being one the service dispatches.
pub const ACTIONS: &[Action] = &[
    Action::new("status", "GET", "/api/status"),
    Action::new("sessions", "GET", "/api/sessions"),
    Action::new("hostkeys", "GET", "/api/hostkeys"),
    Action::new("list-local", "GET", "/api/local/list"),
    Action::new("list-remote", "GET", "/api/remote/list"),
    Action::new("open-tab", "POST", "/api/tabs/open"),
    Action::new("close-tab", "POST", "/api/tabs/close"),
    Action::new("mkdir-local", "POST", "/api/local/mkdir"),
    Action::new("delete-local", "POST", "/api/local/delete"),
    Action::new("rename-local", "POST", "/api/local/rename"),
    Action::new("mkdir-remote", "POST", "/api/remote/mkdir"),
    Action::new("delete-remote", "POST", "/api/remote/delete"),
    Action::new("rename-remote", "POST", "/api/remote/rename"),
    Action::new("upload", "POST", "/api/transfer/upload"),
    Action::new("download", "POST", "/api/transfer/download"),
    Action::new("sync-preview", "POST", "/api/sync/preview"),
    Action::new("sync-run", "POST", "/api/sync/run"),
    Action::new("transfers", "GET", "/api/transfers"),
    Action::new("queue-pause", "POST", "/api/queue/pause"),
    Action::new("queue-resume", "POST", "/api/queue/resume"),
    Action::new("queue-cancel", "POST", "/api/queue/cancel"),
    Action::new("queue-clear", "POST", "/api/queue/clear"),
    Action::new("logs", "GET", "/api/logs"),
    Action::new("vault-status", "GET", "/api/vault/status"),
    Action::new("vault-unlock", "POST", "/api/vault/unlock"),
    Action::new("vault-lock", "POST", "/api/vault/lock"),
    Action::new("pending-shares", "GET", "/api/shell/pending"),
];

/// How many lines one request may run. A script is a sequence of ordinary
/// requests, so the cap is about a caller holding a socket open, not about work.
pub const MAX_SCRIPT_LINES: usize = 512;

/// How many actions one script run may execute, counting loop iterations.
/// A script is still a sequence of ordinary requests; this cap keeps a
/// `repeat`/`foreach` nest from holding the channel open indefinitely.
pub const MAX_SCRIPT_STEPS: usize = 4096;

/// The largest count one `repeat` may name. The step cap above still applies
/// to the whole run.
pub const MAX_REPEAT: usize = 1000;

/// How deep `if`/`repeat`/`foreach` blocks may nest in one script.
pub const MAX_SCRIPT_DEPTH: usize = 16;

/// How long one line may be before it is refused unparsed, for the same reason
/// the channel caps an envelope.
pub const MAX_LINE_LEN: usize = 4096;

/// One parsed line: the action it named and the request it became.
pub struct Invocation {
    pub action: &'static str,
    pub envelope: ApiEnvelope,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScriptError {
    /// The line held nothing but whitespace, which the caller should have skipped.
    Empty,
    LineTooLong(usize),
    /// A line whose first token is not an action name.
    UnknownAction(String),
    /// A token that is neither an action name nor `key=value`.
    NotAnAssignment(String),
    /// The same argument twice, where the second would silently win.
    RepeatedArgument(String),
    /// An argument a `GET` line cannot carry: a query string holds text.
    NotScalar { action: &'static str, name: String },
    UnreadableLine(String),
    /// A `$variable` reference the script never set (or a field it lacks).
    UnresolvedVariable(String),
    /// A structural problem in a script: an unclosed block, a stray
    /// `else`/`end`, a malformed directive. The message names the line.
    Malformed(String),
}

impl std::fmt::Display for ScriptError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScriptError::Empty => write!(out, "the line is empty"),
            ScriptError::LineTooLong(len) => write!(out, "a line may be at most {MAX_LINE_LEN} bytes, and this one is {len}"),
            ScriptError::UnknownAction(name) => {
                let known: Vec<&str> = ACTIONS.iter().map(|action| action.name).collect();
                write!(out, "unknown action '{name}'; the script vocabulary is {}", known.join(", "))
            }
            ScriptError::NotAnAssignment(token) => write!(out, "'{token}' is neither an action name nor key=value"),
            ScriptError::RepeatedArgument(name) => write!(out, "'{name}' is given more than once"),
            ScriptError::NotScalar { action, name } => write!(
                out,
                "'{name}' cannot be sent by '{action}': a GET carries its arguments in the query string, so it can only send text, numbers and booleans",
            ),
            ScriptError::UnreadableLine(reason) => write!(out, "the line could not be read: {reason}"),
            ScriptError::UnresolvedVariable(reason) => write!(out, "{reason}"),
            ScriptError::Malformed(reason) => write!(out, "{reason}"),
        }
    }
}

/// The action a name resolves to, if it is one this build scripts.
pub fn lookup(name: &str) -> Option<&'static Action> {
    ACTIONS.iter().find(|action| action.name.eq_ignore_ascii_case(name))
}

/// Turn one line of a script into the request it names.
pub fn parse_line(line: &str) -> Result<Invocation, ScriptError> {
    parse_line_inner(line, None)
}

/// Turn one line into the request it names, expanding `$variable`
/// references in argument values from `vars` first. A variable holding an
/// object or array expands to its JSON text, which then types as JSON;
/// `$name.field` and `$name[index]`-style dotted paths walk objects and
/// arrays. `$$` is a literal dollar sign.
pub fn parse_line_with_vars(
    line: &str,
    vars: &std::collections::HashMap<String, Value>,
) -> Result<Invocation, ScriptError> {
    parse_line_inner(line, Some(vars))
}

fn parse_line_inner(
    line: &str,
    vars: Option<&std::collections::HashMap<String, Value>>,
) -> Result<Invocation, ScriptError> {
    if line.len() > MAX_LINE_LEN {
        return Err(ScriptError::LineTooLong(line.len()));
    }
    let tokens = sshboss_engine::script_params::tokenize_script_line(line.trim())
        .map_err(ScriptError::UnreadableLine)?;
    let mut tokens = tokens.into_iter();
    let Some(name) = tokens.next() else { return Err(ScriptError::Empty) };
    let action = lookup(&name).ok_or_else(|| ScriptError::UnknownAction(name.clone()))?;
    let raw_tokens: Vec<String> = tokens.collect();
    build_invocation(action, &raw_tokens, vars)
}

/// Build an action's envelope from its raw `key=value` tokens, expanding
/// `$variable` references first when `vars` is given. With `vars` unset the
/// tokens are used as written, which is how a whole script is validated
/// before anything runs.
pub fn build_invocation(
    action: &Action,
    raw_tokens: &[String],
    vars: Option<&std::collections::HashMap<String, Value>>,
) -> Result<Invocation, ScriptError> {
    let mut arguments: Vec<(String, Value)> = Vec::new();
    for token in raw_tokens {
        let Some((key, raw)) = token.split_once('=') else {
            return Err(ScriptError::NotAnAssignment(token.clone()));
        };
        if key.is_empty() {
            return Err(ScriptError::NotAnAssignment(token.clone()));
        }
        if arguments.iter().any(|(seen, _)| seen.as_str() == key) {
            return Err(ScriptError::RepeatedArgument(key.to_string()));
        }
        let value = match vars {
            Some(vars) => {
                let expanded = expand_variables(raw, vars).map_err(ScriptError::UnresolvedVariable)?;
                argument_value(&expanded)
            }
            None => argument_value(raw),
        };
        arguments.push((key.to_string(), value));
    }
    let envelope = if action.method == "GET" {
        let mut pairs = Vec::with_capacity(arguments.len());
        for (key, value) in &arguments {
            let text = scalar_text(value).ok_or_else(|| ScriptError::NotScalar { action: action.name, name: key.clone() })?;
            pairs.push(format!("{}={}", sshboss_crypto::encoding::rfc3986_encode(key, false), sshboss_crypto::encoding::rfc3986_encode(&text, false)));
        }
        let path = if pairs.is_empty() { action.path.to_string() } else { format!("{}?{}", action.path, pairs.join("&")) };
        ApiEnvelope { method: action.method.to_string(), path, body: json!({}) }
    } else {
        let mut body = Map::new();
        for (key, value) in arguments {
            body.insert(key, value);
        }
        ApiEnvelope { method: action.method.to_string(), path: action.path.to_string(), body: Value::Object(body) }
    };
    Ok(Invocation { action: action.name, envelope })
}

/// An argument's value, typed the way a script author would write it.
pub(crate) fn argument_value(raw: &str) -> Value {
    match raw {
        "true" => return json!(true),
        "false" => return json!(false),
        "null" => return Value::Null,
        _ => {}
    }
    if raw.starts_with('{') || raw.starts_with('[') {
        if let Ok(value @ (Value::Object(_) | Value::Array(_))) = serde_json::from_str::<Value>(raw) {
            return value;
        }
    }
    // A leading zero is a name, not a number: `path=007` is a path.
    if !raw.is_empty() && raw.chars().all(|character| character.is_ascii_digit()) && (raw == "0" || !raw.starts_with('0')) {
        if let Ok(number) = raw.parse::<i64>() { return json!(number); }
    }
    json!(raw)
}

/// The text a `GET` line can put in a query string.
fn scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::Null => Some(String::new()),
        Value::Object(_) | Value::Array(_) => None,
    }
}

/// Whether `name` can be a script variable: `[A-Za-z_][A-Za-z0-9_]*`.
fn is_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Expand `$name`, `$name.path…` and `${name.path}` references in `raw`
/// from `vars`. A dotted segment is consumed only while the value reached
/// so far is an object or array, so `$name.txt` on a string variable
/// expands the string and keeps the literal `.txt`; use `${name.txt}` to
/// address a field unambiguously. Objects and arrays expand to JSON text.
pub fn expand_variables(
    raw: &str,
    vars: &std::collections::HashMap<String, Value>,
) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'$' {
            // Copy one UTF-8 char through (`$` and the ASCII syntax scanned
            // below can never appear inside a multi-byte sequence).
            let ch = raw[i..].chars().next().expect("byte index on a char boundary");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        match bytes.get(i + 1) {
            Some(b'$') => {
                out.push('$');
                i += 2;
            }
            Some(b'{') => {
                let Some(close) = raw[i + 2..].find('}') else {
                    return Err("an unclosed `${…}` variable reference".to_string());
                };
                let inside = &raw[i + 2..i + 2 + close];
                let (name, segments) = split_variable_path(inside);
                let value = variable_value(vars, name, &segments)?;
                out.push_str(&variable_text(&value));
                i += 2 + close + 1;
            }
            Some(b) if b.is_ascii_alphabetic() || *b == b'_' => {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                let name = &raw[start..end];
                let mut value = vars
                    .get(name)
                    .cloned()
                    .ok_or_else(|| format!("${name} is not set"))?;
                // Consume `.segment` steps while the value is composite.
                loop {
                    if bytes.get(end) != Some(&b'.') {
                        break;
                    }
                    let seg_start = end + 1;
                    let mut seg_end = seg_start;
                    while seg_end < bytes.len()
                        && (bytes[seg_end].is_ascii_alphanumeric() || bytes[seg_end] == b'_')
                    {
                        seg_end += 1;
                    }
                    if seg_end == seg_start {
                        break;
                    }
                    let segment = &raw[seg_start..seg_end];
                    value = match &value {
                        Value::Object(map) => map
                            .get(segment)
                            .cloned()
                            .ok_or_else(|| format!("${name} has no field '{segment}'"))?,
                        Value::Array(items) => {
                            let index: usize = segment
                                .parse()
                                .map_err(|_| format!("${name} is an array; '{segment}' is not an index"))?;
                            items
                                .get(index)
                                .cloned()
                                .ok_or_else(|| format!("${name}[{index}] is out of range"))?
                        }
                        _ => break,
                    };
                    end = seg_end;
                }
                out.push_str(&variable_text(&value));
                i = end;
            }
            _ => {
                out.push('$');
                i += 1;
            }
        }
    }
    Ok(out)
}

fn split_variable_path(text: &str) -> (&str, Vec<&str>) {
    match text.split_once('.') {
        Some((name, rest)) => (name, rest.split('.').collect()),
        None => (text, Vec::new()),
    }
}

fn variable_value(
    vars: &std::collections::HashMap<String, Value>,
    name: &str,
    segments: &[&str],
) -> Result<Value, String> {
    if !is_variable_name(name) {
        return Err(format!("'{name}' is not a variable name"));
    }
    let mut value = vars
        .get(name)
        .cloned()
        .ok_or_else(|| format!("${name} is not set"))?;
    for segment in segments {
        value = match &value {
            Value::Object(map) => map
                .get(*segment)
                .cloned()
                .ok_or_else(|| format!("${name} has no field '{segment}'"))?,
            Value::Array(items) => {
                let index: usize = segment
                    .parse()
                    .map_err(|_| format!("${name} is an array; '{segment}' is not an index"))?;
                items
                    .get(index)
                    .cloned()
                    .ok_or_else(|| format!("${name}[{index}] is out of range"))?
            }
            _ => return Err(format!("${name} has no field '{segment}'")),
        };
    }
    Ok(value)
}

/// The text a variable expands to inside an argument.
fn variable_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Null => "null".to_string(),
        Value::Object(_) | Value::Array(_) => value.to_string(),
    }
}

/// One statement of a parsed script. Action lines keep their tokens so
/// `$variable` expansion happens at execution time, once per iteration.
#[derive(Debug)]
pub enum Statement {
    Action { line: usize, action: &'static Action, args: Vec<String> },
    Set { line: usize, name: String, raw_value: String },
    Capture { line: usize, name: String, action: &'static Action, args: Vec<String> },
    If { line: usize, condition: Condition, then_body: Vec<Statement>, else_body: Vec<Statement> },
    Repeat { line: usize, count_raw: String, body: Vec<Statement> },
    Foreach { line: usize, name: String, list_raw: String, body: Vec<Statement> },
}

/// An `if` condition: a value, optionally compared with another. Both
/// sides are expanded and typed like argument values when evaluated.
#[derive(Debug)]
pub struct Condition {
    pub lhs_raw: String,
    pub op: Option<String>,
    pub rhs_raw: String,
}

/// Parse a whole script (already stripped of blank lines and comments)
/// into statements, validating every action line as written. Nothing runs
/// until this succeeds, so a typo in the last line cannot leave the first
/// lines executed. Errors name their source line (1-based, counting the
/// stripped lines the caller kept).
pub fn parse_script(lines: &[String]) -> Result<Vec<Statement>, String> {
    let mut pos = 0usize;
    let (statements, terminator) = parse_block(lines, &mut pos, 0)?;
    if let Some((kind, line)) = terminator {
        return Err(format!("line {line}: '{kind}' without a matching opener"));
    }
    Ok(statements)
}

/// Parse statements until `else`/`end` (returned as the terminator) or the
/// end of the script.
fn parse_block(
    lines: &[String],
    pos: &mut usize,
    depth: usize,
) -> Result<(Vec<Statement>, Option<(String, usize)>), String> {
    let mut statements = Vec::new();
    while *pos < lines.len() {
        let line_no = *pos + 1;
        let raw = &lines[*pos];
        *pos += 1;
        if raw.len() > MAX_LINE_LEN {
            return Err(format!("line {line_no}: a line may be at most {MAX_LINE_LEN} bytes, and this one is {}", raw.len()));
        }
        let tokens = sshboss_engine::script_params::tokenize_script_line(raw.trim())
            .map_err(|reason| format!("line {line_no}: the line could not be read: {reason}"))?;
        let Some(first) = tokens.first() else { continue };
        let keyword = first.to_ascii_lowercase();
        let at_line = |error: ScriptError| format!("line {line_no}: {error}");
        match keyword.as_str() {
            "else" => {
                if tokens.len() != 1 {
                    return Err(format!("line {line_no}: 'else' takes no arguments"));
                }
                return Ok((statements, Some(("else".to_string(), line_no))));
            }
            "end" => {
                if tokens.len() != 1 {
                    return Err(format!("line {line_no}: 'end' takes no arguments"));
                }
                return Ok((statements, Some(("end".to_string(), line_no))));
            }
            "set" => {
                let Some(token) = tokens.get(1) else {
                    return Err(format!("line {line_no}: 'set' needs a name=value"));
                };
                if tokens.len() != 2 {
                    return Err(format!("line {line_no}: 'set' takes exactly one name=value; quote a value containing spaces"));
                }
                let Some((name, raw_value)) = token.split_once('=') else {
                    return Err(format!("line {line_no}: 'set' needs a name=value"));
                };
                if !is_variable_name(name) {
                    return Err(format!("line {line_no}: '{name}' is not a variable name"));
                }
                statements.push(Statement::Set { line: line_no, name: name.to_string(), raw_value: raw_value.to_string() });
            }
            "capture" => {
                let (Some(name), Some(action_name)) = (tokens.get(1), tokens.get(2)) else {
                    return Err(format!("line {line_no}: 'capture' needs a variable name and an action"));
                };
                if !is_variable_name(name) {
                    return Err(format!("line {line_no}: '{name}' is not a variable name"));
                }
                let action = lookup(action_name).ok_or_else(|| at_line(ScriptError::UnknownAction(action_name.clone())))?;
                let args: Vec<String> = tokens[3..].to_vec();
                build_invocation(action, &args, None).map_err(at_line)?;
                statements.push(Statement::Capture { line: line_no, name: name.clone(), action, args });
            }
            "if" => {
                if depth >= MAX_SCRIPT_DEPTH {
                    return Err(format!("line {line_no}: blocks may nest at most {MAX_SCRIPT_DEPTH} deep"));
                }
                let condition = parse_condition(&tokens[1..]).map_err(|reason| format!("line {line_no}: {reason}"))?;
                let (then_body, terminator) = parse_block(lines, pos, depth + 1)?;
                let mut else_body = Vec::new();
                match terminator {
                    Some((kind, _)) if kind == "else" => {
                        let (body, terminator) = parse_block(lines, pos, depth + 1)?;
                        if !matches!(&terminator, Some((kind, _)) if kind == "end") {
                            return Err(format!("line {line_no}: this 'if' is missing its 'end'"));
                        }
                        else_body = body;
                    }
                    Some((kind, _)) if kind == "end" => {}
                    _ => return Err(format!("line {line_no}: this 'if' is missing its 'end'")),
                }
                statements.push(Statement::If { line: line_no, condition, then_body, else_body });
            }
            "repeat" => {
                if depth >= MAX_SCRIPT_DEPTH {
                    return Err(format!("line {line_no}: blocks may nest at most {MAX_SCRIPT_DEPTH} deep"));
                }
                if tokens.len() != 2 {
                    return Err(format!("line {line_no}: 'repeat' takes exactly one count"));
                }
                let (body, terminator) = parse_block(lines, pos, depth + 1)?;
                if !matches!(&terminator, Some((kind, _)) if kind == "end") {
                    return Err(format!("line {line_no}: this 'repeat' is missing its 'end'"));
                }
                statements.push(Statement::Repeat { line: line_no, count_raw: tokens[1].clone(), body });
            }
            "foreach" => {
                if depth >= MAX_SCRIPT_DEPTH {
                    return Err(format!("line {line_no}: blocks may nest at most {MAX_SCRIPT_DEPTH} deep"));
                }
                if tokens.len() != 4 || !tokens[2].eq_ignore_ascii_case("in") {
                    return Err(format!("line {line_no}: 'foreach' takes a variable name, 'in', and a list"));
                }
                if !is_variable_name(&tokens[1]) {
                    return Err(format!("line {line_no}: '{}' is not a variable name", tokens[1]));
                }
                let (body, terminator) = parse_block(lines, pos, depth + 1)?;
                if !matches!(&terminator, Some((kind, _)) if kind == "end") {
                    return Err(format!("line {line_no}: this 'foreach' is missing its 'end'"));
                }
                statements.push(Statement::Foreach { line: line_no, name: tokens[1].clone(), list_raw: tokens[3].clone(), body });
            }
            _ => {
                let action = lookup(first).ok_or_else(|| at_line(ScriptError::UnknownAction(first.clone())))?;
                let args: Vec<String> = tokens[1..].to_vec();
                build_invocation(action, &args, None).map_err(at_line)?;
                statements.push(Statement::Action { line: line_no, action, args });
            }
        }
    }
    Ok((statements, None))
}

fn parse_condition(tokens: &[String]) -> Result<Condition, String> {
    match tokens.len() {
        1 => Ok(Condition { lhs_raw: tokens[0].clone(), op: None, rhs_raw: String::new() }),
        3 => {
            const OPERATORS: &[&str] = &["==", "!=", "<", "<=", ">", ">="];
            if !OPERATORS.contains(&tokens[1].as_str()) {
                return Err(format!("'{}' is not a comparison operator (==, !=, <, <=, >, >=)", tokens[1]));
            }
            Ok(Condition { lhs_raw: tokens[0].clone(), op: Some(tokens[1].clone()), rhs_raw: tokens[2].clone() })
        }
        _ => Err("'if' takes one value, or a value, an operator and a value".to_string()),
    }
}

/// Whether a typed value counts as true in an `if`: not null, false, zero,
/// or empty text/array/object.
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// Evaluate a condition against the current variables.
pub fn eval_condition(
    condition: &Condition,
    vars: &std::collections::HashMap<String, Value>,
) -> Result<bool, String> {
    let lhs = argument_value(&expand_variables(&condition.lhs_raw, vars)?);
    let Some(op) = &condition.op else {
        return Ok(truthy(&lhs));
    };
    let rhs = argument_value(&expand_variables(&condition.rhs_raw, vars)?);
    compare_values(op, &lhs, &rhs)
}

fn compare_values(op: &str, lhs: &Value, rhs: &Value) -> Result<bool, String> {
    // Numbers compare numerically across int/float spellings; everything
    // else must be the same kind to compare at all.
    let numeric = (lhs.as_f64(), rhs.as_f64());
    let ordering = match (lhs, rhs) {
        (Value::Number(_), Value::Number(_)) => {
            let (l, r) = (numeric.0.unwrap_or(0.0), numeric.1.unwrap_or(0.0));
            l.partial_cmp(&r).ok_or_else(|| "cannot compare these numbers".to_string())?
        }
        (Value::String(l), Value::String(r)) => l.cmp(r),
        _ => {
            return match op {
                "==" => Ok(lhs == rhs),
                "!=" => Ok(lhs != rhs),
                _ => Err(format!("'{op}' needs two numbers or two pieces of text")),
            };
        }
    };
    Ok(match op {
        "==" => ordering == std::cmp::Ordering::Equal,
        "!=" => ordering != std::cmp::Ordering::Equal,
        "<" => ordering == std::cmp::Ordering::Less,
        "<=" => ordering != std::cmp::Ordering::Greater,
        ">" => ordering == std::cmp::Ordering::Greater,
        ">=" => ordering != std::cmp::Ordering::Less,
        _ => unreachable!("operators are validated when the script is parsed"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: Vec<(&str, Value)>) -> std::collections::HashMap<String, Value> {
        pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
    }

    #[test]
    fn expansion_walks_objects_arrays_and_keeps_literal_dots_on_scalars() {
        let vars = vars(vec![
            ("user", json!({"name": "alice", "ids": [10, 20]})),
            ("file", json!("notes")),
            ("tab", json!(7)),
        ]);
        assert_eq!(expand_variables("$user.name", &vars).unwrap(), "alice");
        assert_eq!(expand_variables("${user.ids.1}", &vars).unwrap(), "20");
        assert_eq!(expand_variables("/tmp/$file.txt", &vars).unwrap(), "/tmp/notes.txt");
        assert_eq!(expand_variables("tab=$tab", &vars).unwrap(), "tab=7");
        assert_eq!(expand_variables("cost $$5", &vars).unwrap(), "cost $5");
        assert_eq!(
            expand_variables("ids=$user.ids", &vars).unwrap(),
            "ids=[10,20]"
        );
        assert!(expand_variables("$missing", &vars).unwrap_err().contains("not set"));
        assert!(expand_variables("$user.nope", &vars).unwrap_err().contains("no field"));
    }

    #[test]
    fn parse_line_with_vars_types_expanded_values() {
        let vars = vars(vec![("tab", json!(7)), ("cfg", json!({"a": 1}))]);
        let invocation = parse_line_with_vars("list-remote tab=$tab path=/photos", &vars).unwrap();
        assert_eq!(invocation.envelope.path, "/api/remote/list?tab=7&path=%2Fphotos");
        let invocation = parse_line_with_vars("open-tab session=$cfg", &vars).unwrap();
        assert_eq!(invocation.envelope.body["session"], json!({"a": 1}));
        assert!(matches!(
            parse_line_with_vars("list-remote tab=$missing", &vars),
            Err(ScriptError::UnresolvedVariable(_))
        ));
    }

    #[test]
    fn conditions_compare_expanded_values() {
        let vars = vars(vec![("status", json!(200)), ("name", json!("alice"))]);
        let eval = |text: &str| {
            let tokens = sshboss_engine::script_params::tokenize_script_line(text).unwrap();
            eval_condition(&parse_condition(&tokens).unwrap(), &vars).unwrap()
        };
        assert!(eval("$status == 200"));
        assert!(!eval("$status != 200"));
        assert!(eval("$status >= 200"));
        assert!(eval("$name == alice"));
        assert!(eval("$status"));
        assert!(!eval("$name == bob"));
    }

    #[test]
    fn script_parser_builds_nested_blocks_and_rejects_unclosed_ones() {
        let lines = vec![
            "capture ts status".to_string(),
            "if $result.success".to_string(),
            "  repeat 2".to_string(),
            "    set n=$status".to_string(),
            "  end".to_string(),
            "else".to_string(),
            "  foreach item in $result.items".to_string(),
            "    transfers".to_string(),
            "  end".to_string(),
            "end".to_string(),
        ];
        let statements = parse_script(&lines).unwrap();
        assert_eq!(statements.len(), 2);
        let unclosed = vec!["if $status".to_string(), "  status".to_string()];
        assert!(parse_script(&unclosed).unwrap_err().contains("missing its 'end'"));
        let stray = vec!["end".to_string()];
        assert!(parse_script(&stray).unwrap_err().contains("without a matching opener"));
        let bad_action = vec!["repeat 2".to_string(), "  nosuchaction".to_string(), "end".to_string()];
        assert!(parse_script(&bad_action).unwrap_err().contains("unknown action"));
        let bad_set = vec!["set 1bad=x".to_string()];
        assert!(parse_script(&bad_set).unwrap_err().contains("not a variable name"));
    }
}
