// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read one consistent Windows timezone identity and its annual rules.

use std::io;
use windows_sys::Win32::Foundation::SYSTEMTIME;
use windows_sys::Win32::System::Time::{
    DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation, GetTimeZoneInformationForYear,
    TIME_ZONE_ID_INVALID, TIME_ZONE_INFORMATION,
};

pub struct WindowsTimeZone(DYNAMIC_TIME_ZONE_INFORMATION);

#[derive(Clone, Copy, Debug)]
pub struct ChangeDate {
    pub year: u16,
    pub month: u16,
    pub weekday: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub millisecond: u16,
}

impl From<SYSTEMTIME> for ChangeDate {
    fn from(value: SYSTEMTIME) -> Self {
        Self {
            year: value.wYear,
            month: value.wMonth,
            weekday: value.wDayOfWeek,
            day: value.wDay,
            hour: value.wHour,
            minute: value.wMinute,
            second: value.wSecond,
            millisecond: value.wMilliseconds,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct YearSettings {
    pub bias: i32,
    pub standard_bias: i32,
    pub daylight_bias: i32,
    pub standard_date: ChangeDate,
    pub daylight_date: ChangeDate,
}

impl WindowsTimeZone {
    /// # Errors
    /// Propagates an OS failure to obtain the active zone.
    pub fn current() -> io::Result<Self> {
        let mut zone = DYNAMIC_TIME_ZONE_INFORMATION::default();
        // SAFETY: The API writes one correctly sized, initialized output and retains no pointer.
        if unsafe { GetDynamicTimeZoneInformation(&raw mut zone) } == TIME_ZONE_ID_INVALID {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(zone))
    }

    /// # Errors
    /// Propagates failures for the requested local calendar year.
    pub fn year(&self, year: u16) -> io::Result<YearSettings> {
        let zone = &self.0;
        if zone.DynamicDaylightTimeDisabled || zone.TimeZoneKeyName[0] == 0 {
            // A custom or frozen schedule may still contain explicit transition dates.
            return Ok(YearSettings {
                bias: zone.Bias,
                standard_bias: zone.StandardBias,
                daylight_bias: zone.DaylightBias,
                standard_date: zone.StandardDate.into(),
                daylight_date: zone.DaylightDate.into(),
            });
        }
        let mut info = TIME_ZONE_INFORMATION::default();
        // SAFETY: Input and output are distinct, live Win32 structures for the entire call.
        if unsafe { GetTimeZoneInformationForYear(year, zone, &raw mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(YearSettings {
            bias: info.Bias,
            standard_bias: info.StandardBias,
            daylight_bias: info.DaylightBias,
            standard_date: info.StandardDate.into(),
            daylight_date: info.DaylightDate.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_time_conversion_keeps_the_fractional_second() {
        for fraction in [0, 1, 499, 999] {
            let date = ChangeDate::from(SYSTEMTIME {
                wHour: 23,
                wMinute: 59,
                wSecond: 59,
                wMilliseconds: fraction,
                ..SYSTEMTIME::default()
            });
            assert_eq!(
                (date.hour, date.minute, date.second, date.millisecond),
                (23, 59, 59, fraction)
            );
        }
    }
}
