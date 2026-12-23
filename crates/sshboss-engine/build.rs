use std::time::{SystemTime, UNIX_EPOCH};

// Match the fixed UTC-9 build stamp used by sshboss-xtask's UI build. CI sets
// SOURCE_DATE_EPOCH for reproducible builds; local builds use the current time.
fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let seconds = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(value) => value.parse::<i64>().ok().filter(|value| *value > 0)
            .expect("SOURCE_DATE_EPOCH must be a positive integer"),
        Err(_) => SystemTime::now().duration_since(UNIX_EPOCH)
            .expect("system clock predates the Unix epoch").as_secs() as i64,
    };
    println!("cargo:rustc-env=SSHBOSS_BUILD_NAME=sshboss-{}", sshboss_types::date::build_stamp(seconds));
}
