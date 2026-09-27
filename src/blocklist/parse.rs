use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Default)]
pub(super) struct ParsedFeed {
    pub(super) addrs: Vec<IpAddr>,
    /// 1-based, as an editor counts.
    pub(super) invalid_lines: Vec<usize>,
}

/// One address per line. A line that isn't one is set aside rather than
/// failing the body: the feed is a third party's, and one bad line
/// shouldn't cost every other entry.
pub(super) fn blocked_addrs(body: &str) -> ParsedFeed {
    let mut parsed = ParsedFeed::default();
    for (index, line) in body.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match IpAddr::from_str(line) {
            Ok(addr) => parsed.addrs.push(addr),
            Err(_) => parsed.invalid_lines.push(index + 1),
        }
    }
    parsed
}

#[cfg(test)]
#[path = "tests/parse.rs"]
mod tests;
