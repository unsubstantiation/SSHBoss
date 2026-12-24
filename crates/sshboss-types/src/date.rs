//! Proleptic Gregorian dates in UTC, after Howard Hinnant's algorithms, and the
//! system clock as Unix time.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// English month abbreviations as `ls -l`, HTTP and FTP listings write them.
pub const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn since_epoch() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Seconds since the Unix epoch, or 0 when the clock is set before it.
pub fn unix_now() -> u64 {
    since_epoch().as_secs()
}

/// Milliseconds since the Unix epoch, or 0 when the clock is set before it.
pub fn unix_now_ms() -> u64 {
    since_epoch().as_millis() as u64
}

/// The `(year, month 1..=12, day 1..=31)` a number of days after 1970-01-01.
pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year as i32, month as u32, day as u32)
}

/// How many days a month has, or `None` when `month` is not 1..=12.
pub fn days_in_month(year: i32, month: u32) -> Option<u32> {
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    })
}

/// Days from 1970-01-01 to a date, or `None` when the calendar has no such day.
pub fn days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1..=days_in_month(year, month)?).contains(&day) {
        return None;
    }
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((i64::from(month) + 9) % 12) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Converts Unix seconds into UTC `(year, month 1..=12, day 1..=31, hour, min, sec)`.
pub fn utc_ymdhms(epoch_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let (y, m, d) = civil_from_days(epoch_secs.div_euclid(86_400));
    let sod = epoch_secs.rem_euclid(86_400) as u32;
    (y, m, d, sod / 3600, (sod % 3600) / 60, sod % 60)
}

/// The day of the week (0 = Sunday) of a UTC time.
pub fn utc_weekday(epoch_secs: i64) -> u32 {
    (epoch_secs.div_euclid(86_400) + 4).rem_euclid(7) as u32
}

/// `YYYYMMDDhhmmss` in UTC, the timestamp of FTP `MDTM`, `MFMT` and `MLSD`.
pub fn format_compact_utc(epoch_secs: i64) -> String {
    let (y, m, d, hh, mm, ss) = utc_ymdhms(epoch_secs);
    format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}")
}

/// An HTTP date (RFC 9110 `IMF-fixdate`): `Tue, 14 Nov 2023 22:13:20 GMT`.
pub fn format_http_date(epoch_secs: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let (y, m, d, hh, mm, ss) = utc_ymdhms(epoch_secs);
    let weekday = WEEKDAYS[utc_weekday(epoch_secs) as usize];
    let month = MONTHS[(m - 1) as usize];
    format!("{weekday}, {d:02} {month} {y:04} {hh:02}:{mm:02}:{ss:02} GMT")
}

/// The build version, `YY-MM-DD-HH` in the fixed UTC-9 offset releases use.
pub fn build_stamp(epoch_seconds: i64) -> String {
    let (year, month, day, hour, _, _) = utc_ymdhms(epoch_seconds - 9 * 3600);
    format!("{:02}-{month:02}-{day:02}-{hour:02}", year.rem_euclid(100))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip_across_eras_and_leap_days() {
        for (date, days) in [
            ((1970, 1, 1), 0),
            ((1969, 12, 31), -1),
            ((2000, 2, 29), 11_016),
            ((2024, 2, 29), 19_782),
            ((9999, 12, 31), 2_932_896),
            ((1, 1, 1), -719_162),
        ] {
            assert_eq!(days_from_civil(date.0, date.1, date.2), Some(days), "{date:?}");
            assert_eq!(civil_from_days(days), date);
        }
        for (year, month, day) in [(2023, 2, 29), (1900, 2, 29), (2024, 4, 31), (2024, 13, 1), (2024, 0, 1), (2024, 1, 0)] {
            assert_eq!(days_from_civil(year, month, day), None, "{year}-{month}-{day}");
        }
    }

    #[test]
    fn utc_times_format_for_ftp_and_http() {
        assert_eq!(utc_ymdhms(-1), (1969, 12, 31, 23, 59, 59));
        assert_eq!(format_compact_utc(1_700_000_000), "20231114221320");
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(format_http_date(1_700_000_000), "Tue, 14 Nov 2023 22:13:20 GMT");
    }

    #[test]
    fn build_stamps_use_the_utc_minus_nine_day() {
        assert_eq!(build_stamp(9 * 3600), "70-01-01-00");
        assert_eq!(build_stamp(9 * 3600 - 1), "69-12-31-23");
    }
}
