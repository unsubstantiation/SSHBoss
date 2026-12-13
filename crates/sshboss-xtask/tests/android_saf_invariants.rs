use sshboss_xtask::{read_text_lf, repo_root};

#[test]
fn test_the_plugin_resolves_before_it_builds_a_document_uri() {
    let plugin = read_text_lf(
        repo_root().join("crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt"),
    )
    .unwrap();
    assert!(plugin.contains("buildChildDocumentsUriUsingTree"));

    let rust_host = read_text_lf(
        repo_root().join("crates/sshboss-platform/src/android_host.rs"),
    )
    .unwrap();
    let res_start = rust_host.find("pub fn resolve_saf_document_id(").unwrap();
    let res_end = rust_host.find("pub struct SafProviderAdapter").unwrap();
    let resolver = &rust_host[res_start..res_end];
    assert!(!resolver.contains("existsDirectly"));
    assert!(resolver.contains("provider.list_children(&tree_uri, &current)"));

    let impl_start = rust_host
        .find("impl<P: RawSafProvider> SafBridge for SafProviderAdapter<P>")
        .unwrap();
    let adapter = &rust_host[impl_start..];
    for method in [
        "fn list_tree(",
        "fn stat_uri(",
        "fn read_uri_bytes(",
        "fn read_uri_chunk(",
        "fn begin_write_uri(",
        "fn append_uri_chunk(",
        "fn write_uri_bytes(",
        "fn mkdir_uri(",
        "fn delete_uri(",
        "fn rename_uri(",
    ] {
        let start = adapter.find(method).unwrap_or_else(|| panic!("missing {method}"));
        let rest = &adapter[start + method.len()..];
        let end = rest.find("\n    fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("resolve_saf_document_id("),
            "{method} operates on a SAF URI without resolving through parent listings"
        );
    }
}
