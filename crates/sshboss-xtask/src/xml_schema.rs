//! Validate `-xmllog` output against `docs/sshboss-session-1.0.xsd` (`check-xml-schema`).
//!
//! Combines an offline, cross-platform validator for every element, sequence,
//! attribute, and scalar type in `docs/sshboss-session-1.0.xsd` with `xmllint
//! --noout --schema` whenever `libxml2-utils` is installed (enforced with
//! `--require-xmllint` in Linux CI).

use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;
use roxmltree::Node;

use crate::{read_text_lf, repo_root};

pub const SESSION_NS: &str = "urn:sshboss:session:1.0";
pub const XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";

fn is_xs_boolean(val: &str) -> bool {
    matches!(val, "true" | "false" | "1" | "0")
}

fn is_xs_integer(val: &str) -> bool {
    let rest = val.strip_prefix(['+', '-']).unwrap_or(val);
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn is_xs_datetime(val: &str) -> bool {
    let re = Regex::new(
        r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?\z",
    )
    .unwrap();
    re.is_match(val)
}

fn check_no_unexpected_text(node: Node<'_, '_>) -> Result<(), String> {
    for child in node.children() {
        if child.is_text() {
            let txt = child.text().unwrap_or("");
            if !txt.trim().is_empty() {
                return Err(format!(
                    "unexpected character content {:?} inside <{}>",
                    txt.trim(),
                    node.tag_name().name()
                ));
            }
        }
    }
    Ok(())
}

fn element_children<'a, 'input>(node: Node<'a, 'input>) -> Result<Vec<Node<'a, 'input>>, String> {
    check_no_unexpected_text(node)?;
    let mut out = Vec::new();
    for child in node.children().filter(|c| c.is_element()) {
        if child.tag_name().namespace() != Some(SESSION_NS) {
            return Err(format!(
                "element <{}> has namespace {:?}, expected {:?}",
                child.tag_name().name(),
                child.tag_name().namespace(),
                SESSION_NS
            ));
        }
        out.push(child);
    }
    Ok(out)
}

fn check_allowed_attrs(node: Node<'_, '_>, allowed: &[&str], required: &[&str]) -> Result<(), String> {
    for attr in node.attributes() {
        if attr.namespace().is_some() || !allowed.contains(&attr.name()) {
            return Err(format!(
                "unexpected attribute {:?} on <{}>",
                attr.name(),
                node.tag_name().name()
            ));
        }
    }
    for &req in required {
        if node.attribute(req).is_none() {
            return Err(format!(
                "missing required attribute {:?} on <{}>",
                req,
                node.tag_name().name()
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ParamKind {
    Str,
    Int,
    DateTime,
}

fn validate_param(node: Node<'_, '_>, kind: ParamKind) -> Result<(), String> {
    check_allowed_attrs(node, &["value"], &[])?;
    let kids = element_children(node)?;
    if !kids.is_empty() {
        return Err(format!(
            "parameter <{}> must not have child elements",
            node.tag_name().name()
        ));
    }
    if let Some(val) = node.attribute("value") {
        match kind {
            ParamKind::Str => {}
            ParamKind::Int if !is_xs_integer(val) => {
                return Err(format!(
                    "invalid xs:integer {:?} on <{}>",
                    val,
                    node.tag_name().name()
                ));
            }
            ParamKind::DateTime if !is_xs_datetime(val) => {
                return Err(format!(
                    "invalid xs:dateTime {:?} on <{}>",
                    val,
                    node.tag_name().name()
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_message(node: Node<'_, '_>) -> Result<(), String> {
    if node.tag_name().name() != "message" {
        return Err(format!("expected <message>, got <{}>", node.tag_name().name()));
    }
    check_allowed_attrs(node, &[], &[])?;
    if node.children().any(|c| c.is_element()) {
        return Err("<message> must contain xs:string text only".to_string());
    }
    Ok(())
}

fn validate_result(node: Node<'_, '_>) -> Result<(), String> {
    if node.tag_name().name() != "result" {
        return Err(format!("expected <result>, got <{}>", node.tag_name().name()));
    }
    check_allowed_attrs(node, &["success"], &["success"])?;
    let success = node.attribute("success").unwrap();
    if !is_xs_boolean(success) {
        return Err(format!("invalid xs:boolean success={success:?} on <result>"));
    }
    for child in element_children(node)? {
        validate_message(child)?;
    }
    Ok(())
}

fn validate_failure(node: Node<'_, '_>) -> Result<(), String> {
    check_allowed_attrs(node, &[], &[])?;
    let kids = element_children(node)?;
    if kids.is_empty() {
        return Err("<failure> requires at least one <message>".to_string());
    }
    for child in kids {
        validate_message(child)?;
    }
    Ok(())
}

fn validate_file_elem(node: Node<'_, '_>) -> Result<(), String> {
    if node.tag_name().name() != "file" {
        return Err(format!("expected <file>, got <{}>", node.tag_name().name()));
    }
    check_allowed_attrs(node, &[], &[])?;
    let kids = element_children(node)?;
    let mut idx = 0usize;
    let take_opt = |idx: &mut usize, name: &str, kind: ParamKind| -> Result<bool, String> {
        if *idx < kids.len() && kids[*idx].tag_name().name() == name {
            validate_param(kids[*idx], kind)?;
            *idx += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    };
    take_opt(&mut idx, "filename", ParamKind::Str)?;
    if !take_opt(&mut idx, "type", ParamKind::Str)? {
        return Err("<file> requires <type> in sequence".to_string());
    }
    take_opt(&mut idx, "size", ParamKind::Int)?;
    take_opt(&mut idx, "modification", ParamKind::DateTime)?;
    take_opt(&mut idx, "permissions", ParamKind::Str)?;
    take_opt(&mut idx, "owner", ParamKind::Str)?;
    take_opt(&mut idx, "group", ParamKind::Str)?;
    if idx != kids.len() {
        return Err(format!(
            "unexpected element <{}> inside <file>",
            kids[idx].tag_name().name()
        ));
    }
    Ok(())
}

fn validate_files(node: Node<'_, '_>) -> Result<(), String> {
    check_allowed_attrs(node, &[], &[])?;
    for child in element_children(node)? {
        validate_file_elem(child)?;
    }
    Ok(())
}

fn validate_optional_seq_then_result(
    op_name: &str,
    kids: &[Node<'_, '_>],
    seq: &[(&str, ParamKind)],
) -> Result<(), String> {
    let mut idx = 0usize;
    for &(name, kind) in seq {
        if idx < kids.len() && kids[idx].tag_name().name() == name {
            validate_param(kids[idx], kind)?;
            idx += 1;
        }
    }
    if idx + 1 != kids.len() {
        return Err(format!(
            "<{op_name}> sequence must end with a single <result> (at child index {idx} of {})",
            kids.len()
        ));
    }
    validate_result(kids[idx])
}

fn check_optional_bool_attr(node: Node<'_, '_>, attr: &str) -> Result<(), String> {
    check_allowed_attrs(node, &[attr], &[])?;
    if let Some(val) = node.attribute(attr) {
        if !is_xs_boolean(val) {
            return Err(format!(
                "invalid xs:boolean {attr}={val:?} on <{}>",
                node.tag_name().name()
            ));
        }
    }
    Ok(())
}

fn validate_operation(node: Node<'_, '_>) -> Result<(), String> {
    let name = node.tag_name().name();
    match name {
        "failure" => validate_failure(node),
        "upload" | "download" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(
                name,
                &kids,
                &[
                    ("filename", ParamKind::Str),
                    ("destination", ParamKind::Str),
                    ("size", ParamKind::Int),
                ],
            )
        }
        "rm" | "mkdir" => {
            check_optional_bool_attr(node, "recursive")?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(name, &kids, &[("filename", ParamKind::Str)])
        }
        "mv" | "cp" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(
                name,
                &kids,
                &[("filename", ParamKind::Str), ("destination", ParamKind::Str)],
            )
        }
        "chmod" => {
            check_optional_bool_attr(node, "recursive")?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(
                name,
                &kids,
                &[
                    ("filename", ParamKind::Str),
                    ("permissions", ParamKind::Str),
                ],
            )
        }
        "touch" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(
                name,
                &kids,
                &[
                    ("filename", ParamKind::Str),
                    ("modification", ParamKind::DateTime),
                ],
            )
        }
        "call" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(
                name,
                &kids,
                &[
                    ("command", ParamKind::Str),
                    ("destination", ParamKind::Str),
                    ("output", ParamKind::Str),
                    ("erroroutput", ParamKind::Str),
                    ("exitcode", ParamKind::Int),
                ],
            )
        }
        "ls" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            let mut idx = 0usize;
            if idx < kids.len() && kids[idx].tag_name().name() == "destination" {
                validate_param(kids[idx], ParamKind::Str)?;
                idx += 1;
            }
            if idx < kids.len() && kids[idx].tag_name().name() == "files" {
                validate_files(kids[idx])?;
                idx += 1;
            }
            if idx + 1 != kids.len() {
                return Err("<ls> must end with a single <result>".to_string());
            }
            validate_result(kids[idx])
        }
        "stat" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            let mut idx = 0usize;
            if idx < kids.len() && kids[idx].tag_name().name() == "filename" {
                validate_param(kids[idx], ParamKind::Str)?;
                idx += 1;
            }
            if idx < kids.len() && kids[idx].tag_name().name() == "file" {
                validate_file_elem(kids[idx])?;
                idx += 1;
            }
            if idx + 1 != kids.len() {
                return Err("<stat> must end with a single <result>".to_string());
            }
            validate_result(kids[idx])
        }
        "checksum" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(
                name,
                &kids,
                &[
                    ("filename", ParamKind::Str),
                    ("algorithm", ParamKind::Str),
                    ("checksum", ParamKind::Str),
                ],
            )
        }
        "cwd" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            validate_optional_seq_then_result(name, &kids, &[("cwd", ParamKind::Str)])
        }
        "difference" => {
            check_allowed_attrs(node, &[], &[])?;
            let kids = element_children(node)?;
            if kids.is_empty() {
                return Err("<difference> requires a trailing <result>".to_string());
            }
            for item in &kids[..kids.len() - 1] {
                match item.tag_name().name() {
                    "action" | "type" | "filename" => validate_param(*item, ParamKind::Str)?,
                    "size" => validate_param(*item, ParamKind::Int)?,
                    "modification" => validate_param(*item, ParamKind::DateTime)?,
                    other => {
                        return Err(format!("unexpected <{other}> inside <difference>"));
                    }
                }
            }
            validate_result(*kids.last().unwrap())
        }
        other => Err(format!("unknown operation element <{other}>")),
    }
}

pub fn validate_session_xml(xml: &str) -> Result<(), String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("invalid XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(SESSION_NS) || root.tag_name().name() != "session" {
        return Err(format!(
            "root element must be <{{{SESSION_NS}}}session>, got {:?} {:?}",
            root.tag_name().namespace(),
            root.tag_name().name()
        ));
    }
    check_allowed_attrs(root, &["name", "start", "id"], &[])?;
    if let Some(start) = root.attribute("start") {
        if !is_xs_datetime(start) {
            return Err(format!("invalid xs:dateTime start={start:?} on <session>"));
        }
    }
    for child in element_children(root)? {
        if child.tag_name().name() == "group" {
            check_allowed_attrs(child, &["name", "start"], &["name", "start"])?;
            let start = child.attribute("start").unwrap();
            if !is_xs_datetime(start) {
                return Err(format!("invalid xs:dateTime start={start:?} on <group>"));
            }
            for op in element_children(child)? {
                validate_operation(op)?;
            }
        } else {
            validate_operation(child)?;
        }
    }
    Ok(())
}

pub fn validate_xsd_well_formed(schema_path: &Path) -> Result<(), String> {
    let text = read_text_lf(schema_path)
        .map_err(|e| format!("failed to read {}: {e}", schema_path.display()))?;
    let doc = roxmltree::Document::parse(&text)
        .map_err(|e| format!("invalid XSD {}: {e}", schema_path.display()))?;
    let root = doc.root_element();
    if root.tag_name().namespace() != Some(XSD_NS) || root.tag_name().name() != "schema" {
        return Err(format!(
            "{} is not an XML Schema document",
            schema_path.display()
        ));
    }
    if root.attribute("targetNamespace") != Some(SESSION_NS) {
        return Err(format!(
            "{} targetNamespace must be {SESSION_NS}",
            schema_path.display()
        ));
    }
    Ok(())
}

fn run_xmllint(schema_path: &Path, xml_path: &Path, require_xmllint: bool) -> Result<bool, String> {
    match Command::new("xmllint")
        .arg("--noout")
        .arg("--schema")
        .arg(schema_path)
        .arg(xml_path)
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                Ok(true)
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr);
                Err(format!(
                    "xmllint rejected {}: {}",
                    xml_path.display(),
                    stderr.trim()
                ))
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if require_xmllint {
                Err("xmllint not found on PATH (--require-xmllint was requested)".to_string())
            } else {
                Ok(false)
            }
        }
        Err(e) => Err(format!("failed to execute xmllint: {e}")),
    }
}

pub fn validate_file(
    schema_path: &Path,
    xml_path: &Path,
    require_xmllint: bool,
) -> Result<(), String> {
    let xml = read_text_lf(xml_path)
        .map_err(|e| format!("failed to read {}: {e}", xml_path.display()))?;
    validate_session_xml(&xml)
        .map_err(|e| format!("{} failed schema validation: {e}", xml_path.display()))?;
    run_xmllint(schema_path, xml_path, require_xmllint)?;
    Ok(())
}

pub fn verify_service_output_xml(xml: &str) -> Result<(), String> {
    validate_session_xml(xml)?;
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("invalid XML: {e}"))?;
    let mut actions = BTreeSet::new();
    let mut values = Vec::new();
    let root = doc.root_element();
    for child in root.children().filter(|c| c.is_element()) {
        if child.has_tag_name((SESSION_NS, "group")) {
            for op in child.children().filter(|c| c.is_element()) {
                actions.insert(op.tag_name().name().to_string());
            }
        } else {
            actions.insert(child.tag_name().name().to_string());
        }
    }
    for elem in doc.descendants().filter(|n| n.is_element()) {
        match elem.tag_name().name() {
            "destination" | "filename" => {
                if let Some(v) = elem.attribute("value") {
                    values.push(v.to_string());
                }
            }
            "result" => {
                if elem.attribute("success") != Some("true") {
                    return Err("expected every <result> in service XML output to have success=\"true\"".to_string());
                }
            }
            _ => {}
        }
    }
    for required in ["mkdir", "upload", "rm"] {
        if !actions.contains(required) {
            return Err(format!(
                "service XML output is missing action <{required}> (saw {actions:?})"
            ));
        }
    }
    if !values.iter().any(|v| v == "/remote") {
        return Err(format!(
            "service XML output is missing path /remote (saw {values:?})"
        ));
    }
    Ok(())
}

pub fn verify_live_output_xml(xml: &str) -> Result<(), String> {
    validate_session_xml(xml)?;
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("invalid XML: {e}"))?;
    for tag in ["upload", "download"] {
        let mut results = Vec::new();
        for op in doc
            .descendants()
            .filter(|n| n.is_element() && n.has_tag_name((SESSION_NS, tag)))
        {
            for res in op
                .children()
                .filter(|c| c.is_element() && c.has_tag_name((SESSION_NS, "result")))
            {
                results.push(res.attribute("success").unwrap_or("").to_string());
            }
        }
        if !results.iter().any(|s| s == "true") {
            return Err(format!(
                "live XML output has no successful <{tag}> record (results: {results:?})"
            ));
        }
    }
    Ok(())
}

pub fn check_all(root: &Path, require_xmllint: bool) -> Result<(), String> {
    let schema_path = root.join("docs/sshboss-session-1.0.xsd");
    validate_xsd_well_formed(&schema_path)?;

    let success_fixture = root.join("fixtures/xml/action-log-success.xml");
    let error_fixture = root.join("fixtures/xml/action-log-error.xml");
    validate_file(&schema_path, &success_fixture, require_xmllint)?;
    validate_file(&schema_path, &error_fixture, require_xmllint)?;

    // Prove the schema validator actively rejects an invalid boolean attribute.
    let broken = read_text_lf(&success_fixture)
        .map_err(|e| format!("failed to read {}: {e}", success_fixture.display()))?
        .replacen(
        "success=\"true\"",
        "success=\"not-a-boolean\"",
        1,
    );
    if validate_session_xml(&broken).is_ok() {
        return Err("schema validator accepted invalid success=\"not-a-boolean\"".to_string());
    }
    let tmp_path = std::env::temp_dir().join(format!(
        "sshboss-invalid-schema-probe-{}.xml",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &broken)
        .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
    let xmllint_probe = run_xmllint(&schema_path, &tmp_path, false);
    let _ = std::fs::remove_file(&tmp_path);
    if matches!(xmllint_probe, Ok(true)) {
        return Err("xmllint accepted invalid success=\"not-a-boolean\"".to_string());
    }

    if let Some(generated) = std::env::var_os("SSHBOSS_XML_SCHEMA_TEST_OUTPUT") {
        let path = PathBuf::from(generated);
        if !path.is_file() {
            return Err(format!("{} does not exist", path.display()));
        }
        validate_file(&schema_path, &path, require_xmllint)?;
    }

    if let Some(service_out) = std::env::var_os("SSHBOSS_XML_SERVICE_OUTPUT") {
        let path = PathBuf::from(service_out);
        if !path.is_file() {
            return Err(format!("{} does not exist", path.display()));
        }
        validate_file(&schema_path, &path, require_xmllint)?;
        let xml = read_text_lf(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        verify_service_output_xml(&xml)?;
    }

    if let Some(live_out) = std::env::var_os("SSHBOSS_XML_LIVE_OUTPUT") {
        let path = PathBuf::from(live_out);
        if !path.is_file() {
            return Err(format!("{} does not exist", path.display()));
        }
        validate_file(&schema_path, &path, require_xmllint)?;
        let xml = read_text_lf(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        verify_live_output_xml(&xml)?;
    }

    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let mut root = repo_root();
    let mut require_xmllint = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--require-xmllint" => require_xmllint = true,
            "--root" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--root requires a directory".to_string());
                };
                root = PathBuf::from(val);
            }
            other => return Err(format!("unknown check-xml-schema flag: {other}")),
        }
        i += 1;
    }
    check_all(&root, require_xmllint)?;
    println!("Validated XML action log fixtures and outputs against docs/sshboss-session-1.0.xsd");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_checked_in_fixtures_validate() {
        let root = repo_root();
        let schema = root.join("docs/sshboss-session-1.0.xsd");
        validate_xsd_well_formed(&schema).unwrap();
        for name in ["action-log-success.xml", "action-log-error.xml"] {
            let path = root.join("fixtures/xml").join(name);
            validate_file(&schema, &path, false).unwrap();
        }
    }

    #[test]
    fn test_invalid_log_is_rejected() {
        let root = repo_root();
        let good = read_text_lf(root.join("fixtures/xml/action-log-success.xml")).unwrap();
        let bad_bool = good.replacen("success=\"true\"", "success=\"not-a-boolean\"", 1);
        assert!(validate_session_xml(&bad_bool).is_err());

        let bad_ns = good.replacen(SESSION_NS, "urn:example:wrong", 1);
        assert!(validate_session_xml(&bad_ns).is_err());

        let bad_size = good.replacen("size value=\"1024\"", "size value=\"abc\"", 1);
        assert!(validate_session_xml(&bad_size).is_err());

        let bad_order = r#"<?xml version="1.0" encoding="UTF-8"?>
<session xmlns="urn:sshboss:session:1.0">
  <upload>
    <destination value="/b" />
    <filename value="/a" />
    <result success="true" />
  </upload>
</session>"#;
        assert!(validate_session_xml(bad_order).is_err());
    }

    #[test]
    fn test_service_and_live_output_verifiers() {
        let service_sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<session xmlns="urn:sshboss:session:1.0" start="2026-10-19T10:15:00.000Z">
  <group name="gui-mkdir" start="2026-10-19T10:15:01.000Z">
    <mkdir><filename value="/remote" /><result success="true" /></mkdir>
  </group>
  <group name="gui-upload" start="2026-10-19T10:15:02.000Z">
    <upload><filename value="/local/f" /><destination value="/remote/f" /><size value="5" /><result success="true" /></upload>
  </group>
  <group name="gui-rm" start="2026-10-19T10:15:03.000Z">
    <rm><filename value="/remote/f" /><result success="true" /></rm>
  </group>
</session>"#;
        verify_service_output_xml(service_sample).unwrap();

        let ungrouped_service_sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<session xmlns="urn:sshboss:session:1.0" start="2026-10-19T10:15:00.000Z">
  <mkdir><filename value="/direct" /><result success="true" /></mkdir>
  <upload><filename value="/local" /><destination value="/remote" /><size value="5" /><result success="true" /></upload>
  <rm><filename value="/old" /><result success="true" /></rm>
</session>"#;
        verify_service_output_xml(ungrouped_service_sample).unwrap();

        let live_sample = r#"<?xml version="1.0" encoding="UTF-8"?>
<session xmlns="urn:sshboss:session:1.0" start="2026-10-19T10:15:00.000Z">
  <group name="dav" start="2026-10-19T10:15:01.000Z">
    <upload><filename value="/l" /><destination value="/r" /><result success="true" /></upload>
    <download><filename value="/r" /><destination value="/l2" /><result success="true" /></download>
  </group>
</session>"#;
        verify_live_output_xml(live_sample).unwrap();
    }
}
