fn main() {
    let from_env = std::env::var("HUSHBOX_COMMIT").ok().filter(|value| {
        !value.is_empty() && value.chars().all(|c| c.is_ascii_hexdigit()) && value.len() <= 64
    });
    let sha = from_env.unwrap_or_else(|| {
        let output = std::process::Command::new("git")
            .args(["rev-parse", "--short=12", "HEAD"])
            .output();
        match output {
            Ok(output) if output.status.success() => {
                let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if text.len() >= 7 && text.chars().all(|c| c.is_ascii_hexdigit()) {
                    text
                } else {
                    "unknown".to_string()
                }
            }
            _ => "unknown".to_string(),
        }
    });
    println!("cargo:rustc-env=HUSHBOX_COMMIT={sha}");
    println!("cargo:rerun-if-env-changed=HUSHBOX_COMMIT");
}
