fn main() {
    // Tauri generates `allow-<command>` permissions from this list. The
    // capability file references those names, and an omitted command fails
    // the build with "Permission allow-… not found".
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "unlock",
            "create_vault",
            "lock_vault",
            "list_entries",
            "search_entries",
            "read_entry",
            "reveal_field",
            "copy_field",
            "copy_text",
            "save_entry",
            "delete_entry",
            "import_attachment",
            "export_attachment",
            "remove_attachment",
            "generate_password",
            "generate_passphrase",
            "entry_totp",
            "change_password",
            "begin_rotate_password",
            "commit_rotate_password",
            "begin_regenerate_recovery",
            "commit_regenerate_recovery",
            "begin_rotate_recovery",
            "commit_rotate_recovery",
            "delete_old_backups",
            "export_vault",
            "note_activity",
            "set_lock_policy",
            "security_status",
            "eula_accepted",
            "accept_eula",
            "license_text",
            "third_party_notices",
        ]),
    ))
    .expect("failed to run tauri-build");
}
