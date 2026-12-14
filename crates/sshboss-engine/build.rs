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
    let akst = seconds - 9 * 3600;
    let days = akst.div_euclid(86_400);
    let hour = akst.rem_euclid(86_400) / 3600;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    println!("cargo:rustc-env=SSHBOSS_BUILD_NAME=sshboss-{:02}-{month:02}-{day:02}-{hour:02}", year.rem_euclid(100));
}
