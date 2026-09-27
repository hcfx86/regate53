use std::str::FromStr;

use ipnet::{AddrParseError, IpNet};

#[derive(Debug)]
pub(super) struct InvalidLine {
    /// 1-based, as an editor counts.
    pub(super) line: usize,
    pub(super) source: AddrParseError,
}

/// One CIDR per line. Any line that isn't one rejects the whole body:
/// Cloudflare publishes the file, so a bad line means it isn't the list.
pub(super) fn ranges(body: &str) -> Result<Vec<IpNet>, InvalidLine> {
    body.lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty())
        .map(|(line, cidr)| IpNet::from_str(cidr).map_err(|source| InvalidLine { line, source }))
        .collect()
}

#[cfg(test)]
#[path = "tests/parse.rs"]
mod tests;
