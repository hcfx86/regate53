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
mod tests {
    use super::*;

    fn net(cidr: &str) -> IpNet {
        cidr.parse().unwrap()
    }

    #[test]
    fn parses_both_families_without_a_final_newline() {
        let body = "173.245.48.0/20\n103.21.244.0/22\n2400:cb00::/32";

        let parsed = ranges(body).unwrap();

        assert_eq!(
            parsed,
            [
                net("173.245.48.0/20"),
                net("103.21.244.0/22"),
                net("2400:cb00::/32")
            ]
        );
    }

    #[test]
    fn skips_blank_lines_and_trims_padding() {
        let body = "\n  104.16.0.0/13 \r\n\n\t2606:4700::/32\n";

        let parsed = ranges(body).unwrap();

        assert_eq!(parsed, [net("104.16.0.0/13"), net("2606:4700::/32")]);
    }

    #[test]
    fn an_empty_body_has_no_ranges() {
        assert!(ranges("\n \n").unwrap().is_empty());
    }

    #[test]
    fn rejects_a_bad_line_by_its_number() {
        let body = "104.16.0.0/13\n\n<html>\n2606:4700::/32";

        let invalid_line = ranges(body).unwrap_err();

        assert_eq!(invalid_line.line, 3);
    }

    #[test]
    fn rejects_an_address_without_a_prefix() {
        assert_eq!(ranges("104.16.0.1").unwrap_err().line, 1);
    }
}
