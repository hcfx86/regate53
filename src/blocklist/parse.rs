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
mod tests {
    use super::*;

    fn addr(addr: &str) -> IpAddr {
        addr.parse().unwrap()
    }

    #[test]
    fn parses_both_families_without_a_final_newline() {
        let parsed = blocked_addrs("104.16.93.114\n2606:4700:10::6814:183a");

        assert_eq!(
            parsed.addrs,
            [addr("104.16.93.114"), addr("2606:4700:10::6814:183a")]
        );
        assert!(parsed.invalid_lines.is_empty());
    }

    #[test]
    fn skips_blank_lines_and_trims_padding() {
        let parsed = blocked_addrs("\n  188.114.96.5 \r\n\n\t2606:4700::1\n");

        assert_eq!(parsed.addrs, [addr("188.114.96.5"), addr("2606:4700::1")]);
        assert!(parsed.invalid_lines.is_empty());
    }

    #[test]
    fn an_empty_body_lists_nothing_and_nothing_invalid() {
        let parsed = blocked_addrs("");

        assert!(parsed.addrs.is_empty());
        assert!(parsed.invalid_lines.is_empty());
    }

    #[test]
    fn sets_aside_ranges_comments_and_junk_by_line_number() {
        let body = "188.114.96.5\n104.16.0.0/13\n\n# comment\n<html>\n2606:4700::1";

        let parsed = blocked_addrs(body);

        assert_eq!(parsed.addrs, [addr("188.114.96.5"), addr("2606:4700::1")]);
        assert_eq!(parsed.invalid_lines, [2, 4, 5]);
    }
}
