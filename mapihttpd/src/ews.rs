//! EWS availability service, only GetUserAvailability's free/busy (MS-OXWAVLS): Outlook's scheduling
//! assistant asks it for other people's free/busy. The calendar server answers through an RFC 6638 VFREEBUSY
//! request sent as the authenticated user, so its own free/busy permissions apply.

use crate::auth::{Authenticator, Password};
use crate::backend::Backend;
use crate::request::{self, MapiReply, MapiRequest, Server};
use quick_xml::escape::escape;
use quick_xml::events::Event;
use quick_xml::Reader;
use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PATH: &str = "/EWS/Exchange.asmx";
/// GetUserAvailability is a few KiB even for the 100 mailboxes Exchange allows.
pub const MAX_BODY: usize = 256 * 1024;
const MAX_MAILBOXES: usize = 100;
/// Exchange's limit is 42 days; a little slack for clients that round.
const MAX_WINDOW: i64 = 62 * 86400;

pub fn is_path(path: &str) -> bool {
    path.eq_ignore_ascii_case(PATH)
}

/// Header stage: POST with Basic credentials the authenticator accepts. Returns the canonical user name
/// and the password, which the calendar server needs.
pub async fn check_headers<A: Authenticator, B: Backend>(
    srv: &Server<A, B>,
    req: &MapiRequest<'_>,
    declared_len: Option<u64>,
) -> Result<(String, Password), MapiReply> {
    if req.method != "POST" {
        return Err(request::reply(req, 405, 0));
    }
    let (user, password) = request::basic_credentials(req)?;
    if declared_len.is_some_and(|n| n > MAX_BODY as u64) {
        return Err(request::reply(req, 413, 0));
    }
    let user = request::authenticate(srv, req, &user, &password).await?;
    Ok((user, password))
}

/// Answers a request whose credentials passed `check_headers`: GetUserAvailability, and the calls
/// Outlook makes around it with fixed answers; anything else is a 400.
pub async fn handle_body<A: Authenticator, B: Backend>(
    srv: &Server<A, B>,
    req: &MapiRequest<'_>,
    user: &str,
    password: Password,
) -> MapiReply {
    let leaves = leaves(req.body);
    if let Some(body) = leaves.as_deref().and_then(fixed_reply) {
        return MapiReply {
            xml: true,
            body: body.into_bytes(),
            ..request::reply(req, 200, 0)
        };
    }
    let Some(q) = parse(req.body) else {
        let op = leaves.as_deref().and_then(operation).unwrap_or("malformed");
        eprintln!("openchange-mapihttpd: ews: unsupported request {op}");
        return request::reply(req, 400, 0);
    };
    let ical = vfreebusy(user, &q, now());
    let reply = srv.backend.freebusy(user.to_owned(), password, ical).await;
    let periods = reply.as_deref().map(schedule_response);
    MapiReply {
        xml: true,
        body: response(&q, periods.as_deref()).into_bytes(),
        ..request::reply(req, 200, 0)
    }
}

/// A requester time zone (SerializableTimeZone): local = UTC - bias, in minutes.
#[derive(Debug, Default, Clone, PartialEq)]
struct Zone {
    bias: i64,
    standard: Rule,
    daylight: Rule,
}

/// When a zone's period starts: the `order`th (5 = last) `weekday` (0 = Sunday) of `month` at `time`
/// seconds after local midnight. Month 0 = the zone has no daylight time.
#[derive(Debug, Default, Clone, PartialEq)]
struct Rule {
    bias: i64,
    time: i64,
    order: i64,
    month: i64,
    weekday: i64,
}

#[derive(Debug, Default, PartialEq)]
struct Query {
    zone: Zone,
    mailboxes: Vec<String>,
    /// UTC seconds.
    start: i64,
    end: i64,
    interval: i64,
    merged: bool,
    /// MergedOnly: the merged string without the events.
    merged_only: bool,
    /// The client asked for suggested meeting times too; it expects a SuggestionsResponse then.
    suggestions: bool,
}

/// `kind` is the MergedFreeBusy digit: 1 Tentative, 2 Busy, 3 OOF.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Period {
    start: i64,
    end: i64,
    kind: u8,
}

/// Per requested mailbox, in order: its busy periods, or None when the server gave none for it.
type Answer = Vec<Option<Vec<Period>>>;

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Every element's text with its path of local names ("Body/GetUserAvailabilityRequest/..."), in order;
/// None for malformed XML or a DTD (never expanded).
fn leaves(body: &[u8]) -> Option<Vec<(String, String)>> {
    let mut reader = Reader::from_reader(body);
    let (mut path, mut out): (Vec<String>, Vec<(String, String)>) = (Vec::new(), Vec::new());
    let mut text = String::new();
    loop {
        match reader.read_event().ok()? {
            Event::DocType(_) => return None,
            Event::Start(e) => {
                path.push(String::from_utf8_lossy(e.local_name().as_ref()).into_owned());
                text.clear();
            }
            Event::Empty(e) => {
                path.push(String::from_utf8_lossy(e.local_name().as_ref()).into_owned());
                out.push((path.join("/"), String::new()));
                path.pop();
            }
            Event::Text(t) => text.push_str(&t.decode().ok()?),
            Event::GeneralRef(r) => {
                let s = quick_xml::escape::unescape(&format!("&{};", r.decode().ok()?))
                    .ok()?
                    .into_owned();
                text.push_str(&s);
            }
            Event::End(_) => {
                out.push((path.join("/"), text.trim().to_owned()));
                text.clear();
                path.pop()?;
            }
            Event::Eof if path.is_empty() => return Some(out),
            Event::Eof => return None,
            _ => {}
        }
    }
}

const ENVELOPE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Header><h:ServerVersionInfo MajorVersion="15" MinorVersion="1" MajorBuildNumber="2507" MinorBuildNumber="0" Version="V2017_07_11" xmlns:h="http://schemas.microsoft.com/exchange/services/2006/types"/></s:Header><s:Body>"#;
const MESSAGES: &str = "http://schemas.microsoft.com/exchange/services/2006/messages";

/// The operations with a fixed answer: no room lists, no mail tips, out of office off (this server
/// keeps no OOF state). Without them Outlook gets a 400 at each meeting it schedules.
fn fixed_reply(leaves: &[(String, String)]) -> Option<String> {
    let body = match operation(leaves)? {
        "GetRoomLists" => format!(
            r#"<m:GetRoomListsResponse ResponseClass="Success" xmlns:m="{MESSAGES}"><m:ResponseCode>NoError</m:ResponseCode><m:RoomLists/></m:GetRoomListsResponse>"#
        ),
        "GetServiceConfiguration" => format!(
            r#"<m:GetServiceConfigurationResponse ResponseClass="Success" xmlns:m="{MESSAGES}"><m:ResponseCode>NoError</m:ResponseCode><m:ResponseMessages><m:ServiceConfigurationResponseMessageType ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:MailTipsConfiguration><MailTipsEnabled xmlns="{TYPES}">false</MailTipsEnabled><MaxRecipientsPerGetMailTipsRequest xmlns="{TYPES}">50</MaxRecipientsPerGetMailTipsRequest><MaxMessageSize xmlns="{TYPES}">0</MaxMessageSize><LargeAudienceThreshold xmlns="{TYPES}">25</LargeAudienceThreshold><ShowExternalRecipientCount xmlns="{TYPES}">false</ShowExternalRecipientCount><InternalDomains xmlns="{TYPES}"/><PolicyTipsEnabled xmlns="{TYPES}">false</PolicyTipsEnabled><LargeAudienceCap xmlns="{TYPES}">0</LargeAudienceCap></m:MailTipsConfiguration></m:ServiceConfigurationResponseMessageType></m:ResponseMessages></m:GetServiceConfigurationResponse>"#
        ),
        "GetUserOofSettingsRequest" => format!(
            r#"<GetUserOofSettingsResponse xmlns="{MESSAGES}"><ResponseMessage ResponseClass="Success"><ResponseCode>NoError</ResponseCode></ResponseMessage><OofSettings xmlns="{TYPES}"><OofState>Disabled</OofState><ExternalAudience>None</ExternalAudience><Duration><StartTime>2000-01-01T00:00:00Z</StartTime><EndTime>2000-01-02T00:00:00Z</EndTime></Duration><InternalReply><Message/></InternalReply><ExternalReply><Message/></ExternalReply></OofSettings><AllowExternalOof>None</AllowExternalOof></GetUserOofSettingsResponse>"#
        ),
        // No mail tips: each recipient gets an entry with only its address (the schema's minimum).
        "GetMailTips" => {
            let mut tips = String::new();
            let recipients = leaves
                .iter()
                .filter(|(p, _)| p == "Envelope/Body/GetMailTips/Recipients/Mailbox/EmailAddress")
                .take(MAX_MAILBOXES);
            for (_, address) in recipients {
                let _ = write!(
                    tips,
                    r#"<m:MailTipsResponseMessageType ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode><m:MailTips><RecipientAddress xmlns="{TYPES}"><EmailAddress>{}</EmailAddress><RoutingType>SMTP</RoutingType></RecipientAddress><PendingMailTips xmlns="{TYPES}"/></m:MailTips></m:MailTipsResponseMessageType>"#,
                    escape(address.as_str())
                );
            }
            format!(
                r#"<m:GetMailTipsResponse ResponseClass="Success" xmlns:m="{MESSAGES}"><m:ResponseCode>NoError</m:ResponseCode><m:ResponseMessages>{tips}</m:ResponseMessages></m:GetMailTipsResponse>"#
            )
        }
        _ => return None,
    };
    Some(format!("{ENVELOPE}{body}</s:Body></s:Envelope>\n"))
}

/// The SOAP operation: the element under Body, cut to a log-safe name.
fn operation(leaves: &[(String, String)]) -> Option<&str> {
    let op = leaves
        .iter()
        .find_map(|(p, _)| p.strip_prefix("Envelope/Body/"))?;
    let op = op.split('/').next()?;
    let end = op
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(op.len())
        .min(64);
    Some(&op[..end])
}

fn parse(body: &[u8]) -> Option<Query> {
    const REQ: &str = "Envelope/Body/GetUserAvailabilityRequest/";
    let leaves = leaves(body)?;
    let get = |suffix: &str| {
        leaves
            .iter()
            .find(|(p, _)| p.strip_prefix(REQ) == Some(suffix))
            .map(|(_, v)| v.as_str())
    };
    let num = |suffix: &str| get(suffix).and_then(|v| v.parse::<i64>().ok());
    let rule = |name: &str| -> Option<Rule> {
        let f = |leaf: &str| format!("TimeZone/{name}/{leaf}");
        Some(Rule {
            bias: num(&f("Bias"))?,
            time: get(&f("Time")).and_then(clock)?,
            order: num(&f("DayOrder"))?,
            month: num(&f("Month"))?,
            weekday: weekday(get(&f("DayOfWeek"))?)?,
        })
    };
    let zone = Zone {
        bias: num("TimeZone/Bias")?,
        standard: rule("StandardTime")?,
        daylight: rule("DaylightTime")?,
    };
    let mailboxes: Vec<String> = leaves
        .iter()
        .filter(|(p, _)| p.strip_prefix(REQ) == Some("MailboxDataArray/MailboxData/Email/Address"))
        .map(|(_, v)| v.clone())
        .collect();
    if mailboxes.is_empty() || mailboxes.len() > MAX_MAILBOXES {
        return None;
    }
    let opt = "FreeBusyViewOptions/";
    let start = zone.to_utc(local_time(get(&format!("{opt}TimeWindow/StartTime"))?)?);
    let end = zone.to_utc(local_time(get(&format!("{opt}TimeWindow/EndTime"))?)?);
    let interval = num(&format!("{opt}MergedFreeBusyIntervalInMinutes")).unwrap_or(30);
    let view = get(&format!("{opt}RequestedView")).unwrap_or("FreeBusy");
    if end <= start || end - start > MAX_WINDOW || !(5..=1440).contains(&interval) {
        return None;
    }
    Some(Query {
        zone,
        mailboxes,
        start,
        end,
        interval: interval * 60,
        merged: view.contains("Merged"),
        merged_only: view == "MergedOnly",
        suggestions: leaves.iter().any(|(p, _)| {
            p.strip_prefix(REQ)
                .is_some_and(|p| p.starts_with("SuggestionsViewOptions"))
        }),
    })
}

/// "HH:MM:SS" as seconds.
fn clock(v: &str) -> Option<i64> {
    let mut it = v.split(':').map(|x| x.parse::<i64>().ok());
    let (h, m, s) = (it.next()??, it.next()??, it.next().unwrap_or(Some(0))?);
    Some(h * 3600 + m * 60 + s)
}

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

fn weekday(v: &str) -> Option<i64> {
    WEEKDAYS.iter().position(|d| *d == v).map(|i| i as i64)
}

/// The WorkingHours Outlook shades the grid with, in the requester's zone.
// shortcut: everyone works Monday to Friday 08:00-18:00; read the SOGo calendar settings if that misleads users.
fn working_hours(z: &Zone) -> String {
    let rule = |name: &str, r: &Rule| {
        format!(
            "<t:{name}><t:Bias>{}</t:Bias><t:Time>{:02}:{:02}:{:02}</t:Time><t:DayOrder>{}</t:DayOrder><t:Month>{}</t:Month><t:DayOfWeek>{}</t:DayOfWeek></t:{name}>",
            r.bias,
            r.time / 3600,
            r.time / 60 % 60,
            r.time % 60,
            r.order,
            r.month,
            WEEKDAYS[r.weekday.clamp(0, 6) as usize]
        )
    };
    format!(
        "<t:WorkingHours><t:TimeZone><t:Bias>{}</t:Bias>{}{}</t:TimeZone><t:WorkingPeriodArray><t:WorkingPeriod><t:DayOfWeek>Monday Tuesday Wednesday Thursday Friday</t:DayOfWeek><t:StartTimeInMinutes>480</t:StartTimeInMinutes><t:EndTimeInMinutes>1080</t:EndTimeInMinutes></t:WorkingPeriod></t:WorkingPeriodArray></t:WorkingHours>",
        z.bias,
        rule("StandardTime", &z.standard),
        rule("DaylightTime", &z.daylight)
    )
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's days_from_civil).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// (year, month, day) of a day count (civil_from_days).
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// "YYYY-MM-DDTHH:MM:SS" (fraction and a trailing Z or offset ignored: EWS sends requester-local times)
/// as seconds since the epoch, read as if UTC.
fn local_time(v: &str) -> Option<i64> {
    let (date, time) = v.split_once('T')?;
    let mut d = date.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, dd) = (d.next()??, d.next()??, d.next()??);
    let time = time.get(..8)?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&dd) {
        return None;
    }
    Some(days(y, m, dd) * 86400 + clock(time)?)
}

fn format_local(t: i64) -> String {
    let (y, m, d) = civil(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

impl Rule {
    /// Its start in `year`, in local seconds read as if UTC.
    fn at(&self, year: i64) -> i64 {
        let first = days(year, self.month, 1);
        let next = if self.month == 12 {
            days(year + 1, 1, 1)
        } else {
            days(year, self.month + 1, 1)
        };
        // 1970-01-01 was a Thursday.
        let mut day = first + (self.weekday - (first + 4).rem_euclid(7)).rem_euclid(7);
        day += (self.order.clamp(1, 5) - 1) * 7;
        while day >= next {
            day -= 7;
        }
        day * 86400 + self.time
    }
}

impl Zone {
    /// Minutes to add to local time to get UTC at the UTC instant `t`.
    fn bias_at(&self, t: i64) -> i64 {
        let standard = self.bias + self.standard.bias;
        if self.standard.month == 0 || self.daylight.month == 0 {
            return standard;
        }
        let daylight = self.bias + self.daylight.bias;
        let (year, _, _) = civil((t - standard * 60).div_euclid(86400));
        // Each change is given in the local time that is ending.
        let begin = self.daylight.at(year) + standard * 60;
        let end = self.standard.at(year) + daylight * 60;
        let summer = if begin < end {
            begin <= t && t < end
        } else {
            t >= begin || t < end
        };
        if summer {
            daylight
        } else {
            standard
        }
    }

    fn to_utc(&self, local: i64) -> i64 {
        let guess = local + (self.bias + self.standard.bias) * 60;
        local + self.bias_at(guess) * 60
    }

    fn to_local(&self, utc: i64) -> i64 {
        utc - self.bias_at(utc) * 60
    }
}

fn ical_time(t: i64) -> String {
    let (y, m, d) = civil(t.div_euclid(86400));
    let s = t.rem_euclid(86400);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// An address safe inside an iCalendar property value: one '@', nothing that ends or splits a line or value.
fn plain_address(a: &str) -> bool {
    a.split('@').count() == 2
        && !a.is_empty()
        && a.bytes()
            .all(|b| b.is_ascii_graphic() && !b"\\;:,\"<>".contains(&b))
}

/// The RFC 6638 VFREEBUSY request for every usable address of the query.
fn vfreebusy(user: &str, q: &Query, now: i64) -> String {
    let mut s = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//OpenChange//mapihttpd//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\n",
    );
    let _ = write!(
        s,
        "UID:openchange-fb-{now}-{}\r\nDTSTAMP:{}\r\nDTSTART:{}\r\nDTEND:{}\r\n",
        q.start,
        ical_time(now),
        ical_time(q.start),
        ical_time(q.end)
    );
    if plain_address(user) {
        let _ = write!(s, "ORGANIZER:mailto:{user}\r\n");
    }
    for a in q.mailboxes.iter().filter(|a| plain_address(a)) {
        let _ = write!(s, "ATTENDEE:mailto:{a}\r\n");
    }
    s.push_str("END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    s
}

/// (recipient address, busy periods) of each successful response in a CalDAV schedule-response.
fn schedule_response(body: &str) -> Vec<(String, Vec<Period>)> {
    let Some(leaves) = leaves(body.as_bytes()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let (mut who, mut ok, mut data) = (None, false, None);
    for (path, value) in &leaves {
        match path.rsplit('/').next() {
            Some("recipient") => who = Some(value.clone()),
            Some("request-status") => ok = value.starts_with("2."),
            Some("calendar-data") => data = Some(value.clone()),
            Some("response") => {
                if let (Some(w), true) = (who.take(), ok) {
                    let address = w.strip_prefix("mailto:").unwrap_or(&w).to_owned();
                    out.push((address, busy(data.as_deref().unwrap_or(""))));
                }
                (ok, data) = (false, None);
            }
            _ => {}
        }
    }
    out
}

/// The FREEBUSY periods of a VFREEBUSY reply; FREE ones and unreadable ones are left out.
fn busy(ical: &str) -> Vec<Period> {
    let unfolded = ical
        .replace("\r\n", "\n")
        .replace("\n ", "")
        .replace("\n\t", "");
    let mut out = Vec::new();
    for line in unfolded.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let mut params = name.split(';');
        if !params
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case("FREEBUSY"))
        {
            continue;
        }
        let kind = match params
            .find_map(|p| p.strip_prefix("FBTYPE="))
            .map(str::to_ascii_uppercase)
            .as_deref()
        {
            None | Some("BUSY") => 2,
            Some("BUSY-TENTATIVE") => 1,
            Some("BUSY-UNAVAILABLE") => 3,
            _ => continue,
        };
        for p in value.split(',') {
            let Some((a, b)) = p.split_once('/') else {
                continue;
            };
            let Some(start) = utc_time(a) else { continue };
            let end = utc_time(b).or_else(|| duration(b).map(|d| start + d));
            if let Some(end) = end.filter(|e| *e > start) {
                out.push(Period { start, end, kind });
            }
        }
    }
    out
}

/// "YYYYMMDDTHHMMSSZ" (RFC 5545 requires UTC in FREEBUSY).
fn utc_time(v: &str) -> Option<i64> {
    let b = v.strip_suffix('Z')?.as_bytes();
    if b.len() != 15 || b[8] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| std::str::from_utf8(&b[r]).ok()?.parse::<i64>().ok();
    Some(
        days(n(0..4)?, n(4..6)?, n(6..8)?) * 86400
            + n(9..11)? * 3600
            + n(11..13)? * 60
            + n(13..15)?,
    )
}

/// A positive RFC 5545 duration ("PT1H30M", "P1D", "P2W") in seconds.
fn duration(v: &str) -> Option<i64> {
    let mut rest = v.strip_prefix('P')?;
    let (mut total, mut n, mut in_time) = (0i64, None::<i64>, false);
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match c {
            '0'..='9' => n = Some(n.unwrap_or(0).checked_mul(10)? + i64::from(c as u8 - b'0')),
            'T' => in_time = true,
            _ => {
                let unit = match (c, in_time) {
                    ('W', false) => 604_800,
                    ('D', false) => 86_400,
                    ('H', true) => 3_600,
                    ('M', true) => 60,
                    ('S', true) => 1,
                    _ => return None,
                };
                total = total.checked_add(n.take()?.checked_mul(unit)?)?;
            }
        }
    }
    (total > 0 && n.is_none()).then_some(total)
}

/// The SOAP GetUserAvailabilityResponse. `periods` None: the calendar server could not be asked.
fn response(q: &Query, periods: Option<&[(String, Vec<Period>)]>) -> String {
    exchange_style(&response_prefixed(q, periods))
}

const TYPES: &str = "http://schemas.microsoft.com/exchange/services/2006/types";

/// Exchange writes each types element unprefixed with its own xmlns, never a `t:` prefix: the
/// same XML, but Outlook's availability reader matches the names as Exchange spells them.
fn exchange_style(s: &str) -> String {
    let s = s
        .replace(&format!(" xmlns:t=\"{TYPES}\""), "")
        .replace("</t:", "</");
    let mut out = String::with_capacity(s.len() * 2);
    let mut rest = s.as_str();
    while let Some(i) = rest.find("<t:") {
        out.push_str(&rest[..i]);
        rest = &rest[i + 3..];
        let end = rest.find(['>', '/', ' ']).unwrap_or(rest.len());
        let _ = write!(out, "<{} xmlns=\"{TYPES}\"", &rest[..end]);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

fn response_prefixed(q: &Query, periods: Option<&[(String, Vec<Period>)]>) -> String {
    let answer: Answer = q
        .mailboxes
        .iter()
        .map(|m| {
            periods?
                .iter()
                .find(|(a, _)| a.eq_ignore_ascii_case(m))
                .map(|(_, p)| p.clone())
        })
        .collect();
    let mut s = String::from(ENVELOPE);
    s.push_str(
        r#"<GetUserAvailabilityResponse xmlns="http://schemas.microsoft.com/exchange/services/2006/messages" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><FreeBusyResponseArray>"#,
    );
    for (mailbox, busy) in q.mailboxes.iter().zip(answer) {
        s.push_str("<FreeBusyResponse>");
        let Some(mut busy) = busy else {
            let (code, text) = if periods.is_some() {
                ("ErrorMailRecipientNotFound", "No free/busy for ")
            } else {
                (
                    "ErrorFreeBusyGenerationFailed",
                    "The calendar server did not answer for ",
                )
            };
            let _ = write!(
                s,
                r#"<ResponseMessage ResponseClass="Error"><MessageText>{text}{}</MessageText><ResponseCode>{code}</ResponseCode><DescriptiveLinkKey>0</DescriptiveLinkKey></ResponseMessage><FreeBusyView><t:FreeBusyViewType>None</t:FreeBusyViewType></FreeBusyView></FreeBusyResponse>"#,
                escape(mailbox.as_str())
            );
            continue;
        };
        busy.retain(|p| p.end > q.start && p.start < q.end);
        busy.sort_by_key(|p| (p.start, p.end));
        s.push_str(r#"<ResponseMessage ResponseClass="Success"><ResponseCode>NoError</ResponseCode></ResponseMessage><FreeBusyView>"#);
        if q.merged {
            // The view type answers the one asked for; a Detailed view gets free/busy only, as from Exchange
            // to a user without detail rights.
            let view = if q.merged_only {
                "MergedOnly"
            } else {
                "FreeBusyMerged"
            };
            let _ = write!(
                s,
                "<t:FreeBusyViewType>{view}</t:FreeBusyViewType><t:MergedFreeBusy>"
            );
            let mut t = q.start;
            while t < q.end {
                let slot_end = (t + q.interval).min(q.end);
                let digit = busy
                    .iter()
                    .filter(|p| p.start < slot_end && p.end > t)
                    .map(|p| p.kind)
                    .max()
                    .unwrap_or(0);
                s.push(char::from(b'0' + digit));
                t = slot_end;
            }
            s.push_str("</t:MergedFreeBusy>");
        } else {
            s.push_str("<t:FreeBusyViewType>FreeBusy</t:FreeBusyViewType>");
        }
        if q.merged_only {
            let _ = write!(
                s,
                "{}</FreeBusyView></FreeBusyResponse>",
                working_hours(&q.zone)
            );
            continue;
        }
        s.push_str("<t:CalendarEventArray>");
        for p in &busy {
            let kind = ["Free", "Tentative", "Busy", "OOF"][usize::from(p.kind)];
            let _ = write!(
                s,
                "<t:CalendarEvent><t:StartTime>{}</t:StartTime><t:EndTime>{}</t:EndTime><t:BusyType>{kind}</t:BusyType></t:CalendarEvent>",
                format_local(q.zone.to_local(p.start)),
                format_local(q.zone.to_local(p.end))
            );
        }
        let _ = write!(
            s,
            "</t:CalendarEventArray>{}</FreeBusyView></FreeBusyResponse>",
            working_hours(&q.zone)
        );
    }
    s.push_str("</FreeBusyResponseArray>");
    if q.suggestions {
        // shortcut: no suggested times (Outlook's own grid still shows everyone's free/busy); compute them from
        // the merged strings if users miss the Room Finder suggestions.
        // The schema wants one SuggestionDayResult per day of the window (an empty array is refused).
        s.push_str(r#"<SuggestionsResponse><ResponseMessage ResponseClass="Success"><ResponseCode>NoError</ResponseCode></ResponseMessage><SuggestionDayResultArray>"#);
        let first = q.zone.to_local(q.start).div_euclid(86400) * 86400;
        let last = q.zone.to_local(q.end - 1);
        let mut day = first;
        while day <= last {
            let _ = write!(
                s,
                "<t:SuggestionDayResult><t:Date>{}</t:Date><t:DayQuality>Excellent</t:DayQuality><t:SuggestionArray/></t:SuggestionDayResult>",
                format_local(day)
            );
            day += 86400;
        }
        s.push_str("</SuggestionDayResultArray></SuggestionsResponse>");
    }
    s.push_str("</GetUserAvailabilityResponse></s:Body></s:Envelope>\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUEST: &str =
        include_str!("../../testsuite/modernization/mapihttp/ews-availability-request.xml");

    fn zone_br() -> Zone {
        // Brasília: UTC-3, no daylight time.
        Zone {
            bias: 180,
            ..Zone::default()
        }
    }

    fn zone_us() -> Zone {
        // US Eastern: daylight from the 2nd Sunday of March 02:00 to the 1st Sunday of November 02:00.
        Zone {
            bias: 300,
            standard: Rule {
                bias: 0,
                time: 7200,
                order: 1,
                month: 11,
                weekday: 0,
            },
            daylight: Rule {
                bias: -60,
                time: 7200,
                order: 2,
                month: 3,
                weekday: 0,
            },
        }
    }

    fn utc(v: &str) -> i64 {
        utc_time(v).unwrap()
    }

    #[test]
    fn test_dates() {
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(civil(days(2026, 12, 9)), (2026, 12, 9));
        assert_eq!(civil(days(2024, 2, 29)), (2024, 2, 29));
        assert_eq!(
            local_time("2026-12-09T10:30:00"),
            Some(utc("20261209T103000Z"))
        );
        assert_eq!(local_time("2026-13-09T10:30:00"), None);
        assert_eq!(format_local(utc("20261209T103000Z")), "2026-12-09T10:30:00");
        assert_eq!(duration("PT1H30M"), Some(5400));
        assert_eq!(duration("P1W"), Some(604_800));
        assert_eq!(duration("PT"), None);
        assert_eq!(duration("P1H"), None);
    }

    #[test]
    fn test_zones() {
        let br = zone_br();
        assert_eq!(
            br.to_utc(local_time("2026-12-09T09:00:00").unwrap()),
            utc("20261209T120000Z")
        );
        let us = zone_us();
        // 2026: daylight from March 8 to November 1.
        assert_eq!(
            us.daylight.at(2026),
            local_time("2026-03-08T02:00:00").unwrap()
        );
        assert_eq!(
            us.standard.at(2026),
            local_time("2026-11-01T02:00:00").unwrap()
        );
        assert_eq!(us.bias_at(utc("20260707T120000Z")), 240);
        assert_eq!(us.bias_at(utc("20261209T120000Z")), 300);
        assert_eq!(us.bias_at(utc("20260308T065959Z")), 300);
        assert_eq!(us.bias_at(utc("20260308T070000Z")), 240);
        assert_eq!(
            us.to_local(utc("20260707T120000Z")),
            local_time("2026-07-07T08:00:00").unwrap()
        );
        // Southern hemisphere: daylight across the new year.
        let south = Zone {
            bias: 180,
            standard: Rule {
                month: 2,
                order: 3,
                weekday: 0,
                ..Rule::default()
            },
            daylight: Rule {
                bias: -60,
                month: 11,
                order: 1,
                weekday: 0,
                ..Rule::default()
            },
        };
        assert_eq!(south.bias_at(utc("20270110T120000Z")), 120);
        assert_eq!(south.bias_at(utc("20260610T120000Z")), 180);
        // A last-weekday rule (order 5): last Sunday of October 2026 is the 25th.
        let r = Rule {
            order: 5,
            month: 10,
            weekday: 0,
            ..Rule::default()
        };
        assert_eq!(r.at(2026), local_time("2026-10-25T00:00:00").unwrap());
    }

    #[test]
    fn test_fixed_replies() {
        let ask = |op: &str| {
            let body = format!(
                r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><{op} xmlns="{MESSAGES}"><Mailbox/></{op}></s:Body></s:Envelope>"#
            );
            fixed_reply(&leaves(body.as_bytes()).unwrap())
        };
        assert!(ask("GetRoomLists").unwrap().contains("<m:RoomLists/>"));
        assert!(ask("GetServiceConfiguration")
            .unwrap()
            .contains(">false</MailTipsEnabled>"));
        let oof = ask("GetUserOofSettingsRequest").unwrap();
        assert!(oof.contains("<OofState>Disabled</OofState>") && oof.ends_with("</s:Envelope>\n"));
        assert!(leaves(oof.as_bytes()).is_some(), "well-formed");
        assert!(
            ask("GetUserAvailabilityRequest").is_none() && ask("GetAppMarketplaceUrl").is_none()
        );
        let tips = fixed_reply(
            &leaves(
                br#"<Envelope><Body><GetMailTips><SendingAs><EmailAddress>me@example.invalid</EmailAddress></SendingAs><Recipients><Mailbox><EmailAddress>a&amp;b@example.invalid</EmailAddress></Mailbox><Mailbox><EmailAddress>c@example.invalid</EmailAddress></Mailbox></Recipients></GetMailTips></Body></Envelope>"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(tips.matches("<m:MailTipsResponseMessageType ").count(), 2);
        assert!(tips.contains("<EmailAddress>a&amp;b@example.invalid</EmailAddress>"));
        assert!(!tips.contains("me@example.invalid") && leaves(tips.as_bytes()).is_some());
        let l = leaves("<Envelope><Body><GetéX/></Body></Envelope>".as_bytes()).unwrap();
        assert_eq!(operation(&l), Some("Get"), "log-safe");
    }

    #[test]
    fn test_parse_request() {
        let q = parse(REQUEST.as_bytes()).unwrap();
        assert_eq!(
            q.mailboxes,
            ["ana@example.invalid", "nobody@example.invalid"]
        );
        assert_eq!(q.zone.bias, 180);
        assert_eq!(q.start, utc("20261209T030000Z"));
        assert_eq!(q.end, utc("20261210T030000Z"));
        assert_eq!(q.interval, 1800);
        assert!(q.merged && !q.merged_only && !q.suggestions);
        assert!(parse(b"<a>").is_none());
        let dtd = format!("<!DOCTYPE x [<!ENTITY e \"x\">]>{REQUEST}");
        assert!(parse(dtd.as_bytes()).is_none());
        // A window too long is refused.
        let long = REQUEST.replace("2026-12-10T00:00:00", "2027-06-10T00:00:00");
        assert!(parse(long.as_bytes()).is_none());
    }

    #[test]
    fn test_vfreebusy_skips_unsafe_addresses() {
        let mut q = parse(REQUEST.as_bytes()).unwrap();
        q.mailboxes.push("evil@x\r\nATTENDEE:mailto:y@z".into());
        let ical = vfreebusy("me@example.invalid", &q, utc("20261209T120000Z"));
        assert!(ical.contains("ORGANIZER:mailto:me@example.invalid\r\n"));
        assert!(ical.contains("ATTENDEE:mailto:ana@example.invalid\r\n"));
        assert!(ical.contains("DTSTART:20261209T030000Z\r\nDTEND:20261210T030000Z\r\n"));
        assert!(!ical.contains("evil") && !ical.contains("y@z"));
    }

    #[test]
    fn test_exchange_style_namespaces() {
        let x = exchange_style(
            r#"<R xmlns="m" xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types"><V><t:A>1</t:A><t:B/><t:C k="v"><t:D>2</t:D></t:C></V></R>"#,
        );
        let t = r#"xmlns="http://schemas.microsoft.com/exchange/services/2006/types""#;
        assert_eq!(
            x,
            format!(r#"<R xmlns="m"><V><A {t}>1</A><B {t}/><C {t} k="v"><D {t}>2</D></C></V></R>"#)
        );
        assert!(!response(&parse(REQUEST.as_bytes()).unwrap(), None).contains("t:"));
    }

    #[test]
    fn test_schedule_response_and_soap() {
        let reply = "<?xml version=\"1.0\"?><C:schedule-response xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
            <C:response><C:recipient>mailto:ANA@example.invalid</C:recipient><C:request-status>2.0;Success</C:request-status>\
            <C:calendar-data>BEGIN:VCALENDAR\r\nBEGIN:VFREEBUSY\r\nFREEBUSY;FBTYPE=BUSY:20261209T120000Z/20261209T130000Z\r\n\
            FREEBUSY;FBTYPE=BUSY-TENTATIVE:20261209T1\r\n 40000Z/PT30M\r\nFREEBUSY;FBTYPE=FREE:20261209T150000Z/20261209T160000Z\r\n\
            END:VFREEBUSY\r\nEND:VCALENDAR</C:calendar-data></C:response>\
            <C:response><C:recipient>mailto:nobody@example.invalid</C:recipient><C:request-status>3.7;Invalid Calendar User</C:request-status></C:response>\
            </C:schedule-response>";
        let got = schedule_response(reply);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "ANA@example.invalid");
        assert_eq!(
            got[0].1,
            [
                Period {
                    start: utc("20261209T120000Z"),
                    end: utc("20261209T130000Z"),
                    kind: 2
                },
                Period {
                    start: utc("20261209T140000Z"),
                    end: utc("20261209T143000Z"),
                    kind: 1
                },
            ]
        );
        let q = parse(REQUEST.as_bytes()).unwrap();
        let soap = response_prefixed(&q, Some(&got));
        // 09:00-10:00 Busy and 11:00-11:30 Tentative, Brasília time, in 30-minute slots from 00:00.
        let merged = format!("{}22{}1{}", "0".repeat(18), "00", "0".repeat(25));
        assert!(
            soap.contains(&format!("<t:MergedFreeBusy>{merged}</t:MergedFreeBusy>")),
            "{soap}"
        );
        assert!(soap.contains("<t:StartTime>2026-12-09T09:00:00</t:StartTime><t:EndTime>2026-12-09T10:00:00</t:EndTime><t:BusyType>Busy</t:BusyType>"));
        assert!(soap.contains("<t:BusyType>Tentative</t:BusyType>"));
        assert!(soap.contains("<ResponseCode>ErrorMailRecipientNotFound</ResponseCode>"));
        assert!(leaves(soap.as_bytes()).is_some());
        assert!(!soap.contains("SuggestionsResponse"));
        // What Outlook asks for: MergedOnly, with suggestions.
        let q = parse(
            REQUEST
                .replace("DetailedMerged", "MergedOnly")
                .replace("</t:FreeBusyViewOptions>", "</t:FreeBusyViewOptions><t:SuggestionsViewOptions><t:MeetingDurationInMinutes>30</t:MeetingDurationInMinutes></t:SuggestionsViewOptions>")
                .as_bytes(),
        )
        .unwrap();
        assert!(q.merged_only && q.suggestions);
        let soap = response_prefixed(&q, Some(&got));
        assert!(soap.contains("<t:FreeBusyViewType>MergedOnly</t:FreeBusyViewType>"));
        assert!(!soap.contains("CalendarEventArray") && soap.contains("<SuggestionsResponse>"));
        // One day, 2026-12-09 in Brasília.
        assert_eq!(soap.matches("<t:SuggestionDayResult>").count(), 1);
        assert!(soap.contains("<t:Date>2026-12-09T00:00:00</t:Date>"));
        assert!(soap.contains("<t:WorkingHours><t:TimeZone><t:Bias>180</t:Bias><t:StandardTime><t:Bias>0</t:Bias><t:Time>00:00:00</t:Time>"));
        let down = response_prefixed(&q, None);
        assert_eq!(down.matches("ErrorFreeBusyGenerationFailed").count(), 2);
    }
}
