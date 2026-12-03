//! DNS packet decoder for the local .nord resolver
//!
//! This module provides a layer for parsing a single DNS question from raw UDP bytes

use crate::zone::{NORD_ZONE, NORD_ZONE_SUFFIX};
use pnet_packet::dns::{DnsPacket, DnsQuery, Opcodes};
use thiserror::Error;

/// Errors returned when parsing a DNS query from raw bytes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DnsParseError {
    /// The buffer is too short to contain a valid DNS header or required fields
    #[error("packet too short")]
    PacketTooShort,
    /// The packet is not a DNS query
    #[error("not a DNS query")]
    NotQuery,
    /// The packet has no DNS queries
    #[error("no DNS queries")]
    NoQueries,
    /// The name is not a valid wire format name
    #[error("invalid name")]
    InvalidName,
    /// The opcode is not served for a .nord name
    #[error("unsupported opcode")]
    UnsupportedOpcode,
}

/// Check if `name` is in the `.nord` top-level domain
fn is_nord_name(name: &str) -> bool {
    let normalized = normalize_qname(name);
    if normalized.is_empty() {
        return false;
    }
    normalized == NORD_ZONE || normalized.ends_with(NORD_ZONE_SUFFIX)
}

/// Normalize the name, converting to lowercase and appending trailing dot
pub(crate) fn normalize_qname(name: &str) -> String {
    let mut name = name.trim().to_ascii_lowercase();
    if !name.ends_with('.') {
        name.push('.');
    }
    name
}

/// Parse a DNS Question from raw DNS bytes
pub fn parse_dns_query_packet(packet_bytes: &[u8]) -> Result<DnsPacket<'_>, DnsParseError> {
    let dns_packet = DnsPacket::new(packet_bytes).ok_or(DnsParseError::PacketTooShort)?;

    if dns_packet.get_is_response() != 0 {
        return Err(DnsParseError::NotQuery);
    }

    if dns_packet.get_query_count() == 0 {
        return Err(DnsParseError::NoQueries);
    }

    Ok(dns_packet)
}

/// Longest name on the wire, root label included
const QNAME_MAX_SIZE: usize = 255;
const QNAME_MAX_LABEL_SIZE: usize = 63;

/// True for a wire format name: labels of 1 to 63 bytes, then the root label
fn is_valid_qname(qname: &[u8]) -> bool {
    if qname.len() > QNAME_MAX_SIZE {
        return false;
    }

    let mut rest = qname;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len);
        if len == 0 {
            return tail.is_empty();
        }
        if len > QNAME_MAX_LABEL_SIZE {
            return false;
        }
        let Some(next) = tail.get(len..) else {
            return false;
        };
        rest = next;
    }
    false
}

/// Find the first query for a .nord name
///
/// DNS spec in theory makes it possible to have multiple query per packet
/// but in practice this is never implemented.
/// A .nord query with an invalid name or another opcode is an error.
pub fn find_nord_query(dns_packet: &DnsPacket) -> Result<Option<DnsQuery>, DnsParseError> {
    let nord_query = dns_packet
        .get_queries_iter()
        .map(|question| DnsQuery {
            qname: question.get_qname(),
            qtype: question.get_qtype(),
            qclass: question.get_qclass(),
            payload: Vec::new(),
        })
        .find(|query| is_nord_name(&query.get_qname_parsed()));
    // Non .nord queries will get forwarded
    let Some(query) = nord_query else {
        return Ok(None);
    };
    if !is_valid_qname(&query.qname) {
        return Err(DnsParseError::InvalidName);
    }
    if dns_packet.get_opcode() != Opcodes::StandardQuery {
        return Err(DnsParseError::UnsupportedOpcode);
    }
    Ok(Some(query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dns_parser::{Builder, QueryClass, QueryType};
    use pnet_packet::dns::DnsTypes;

    const REQUEST_ID: u16 = 0x1234;
    const RECURSION_DESIRED: bool = true;

    fn build_dns_query_bytes(qnames: &[&str], qtype: QueryType) -> Vec<u8> {
        let mut builder = Builder::new_query(REQUEST_ID, RECURSION_DESIRED);
        for qname in qnames {
            builder.add_question(qname, false, qtype, QueryClass::IN);
        }
        builder.build().unwrap().to_vec()
    }

    /// Wire name made of `labels`, root label included
    fn name(labels: &[&str]) -> Vec<u8> {
        let mut name = Vec::new();
        for label in labels {
            name.push(label.len() as u8);
            name.extend_from_slice(label.as_bytes());
        }
        name.push(0);
        name
    }

    #[test]
    fn is_valid_qname_wants_labels_up_to_63_bytes_and_a_root_label() {
        let l63 = "a".repeat(63);
        let l64 = "a".repeat(64);
        let l56 = "a".repeat(56);
        let l57 = "a".repeat(57);
        let longest = name(&[&l63, &l63, &l63, &l56, "nord"]);
        assert_eq!(longest.len(), QNAME_MAX_SIZE);

        for valid in [
            name(&["peer", "nord"]),
            // a dot inside a label and a trailing space are valid bytes
            name(&["peer.nord"]),
            name(&["peer", "nord "]),
            longest,
        ] {
            assert!(is_valid_qname(&valid), "{:02x?}", valid);
        }

        let mut no_root_label = name(&["peer", "nord"]);
        no_root_label.pop();
        let mut bytes_after_root = name(&["peer", "nord"]);
        bytes_after_root.push(0);
        // "peer", then a compression pointer
        let compressed = vec![4, b'p', b'e', b'e', b'r', 0xc0, 23];

        for invalid in [
            name(&[&l64, "nord"]),
            // 256 bytes
            name(&[&l63, &l63, &l63, &l57, "nord"]),
            no_root_label,
            bytes_after_root,
            compressed,
        ] {
            assert!(!is_valid_qname(&invalid), "{:02x?}", invalid);
        }
    }

    #[test]
    fn parse_single_a() {
        let bytes = build_dns_query_bytes(&["test.nord"], QueryType::A);
        let packet = parse_dns_query_packet(&bytes).expect("parse should succeed");
        let query = find_nord_query(&packet)
            .unwrap()
            .expect("should have nord query");
        let qname = query.get_qname_parsed();

        assert_eq!(packet.get_id(), REQUEST_ID);
        assert_eq!(qname, "test.nord");
        assert_eq!(query.qtype, DnsTypes::A);
    }

    #[test]
    fn parse_multiple_queries_takes_first() {
        let bytes = build_dns_query_bytes(&["first.nord", "second.nord"], QueryType::A);
        let packet = parse_dns_query_packet(&bytes).expect("parse should succeed");
        let query = find_nord_query(&packet)
            .unwrap()
            .expect("should have nord query");
        let qname = query.get_qname_parsed();
        assert_eq!(qname, "first.nord");
    }

    #[test]
    fn nord_query_is_found_in_a_later_question() {
        let bytes = build_dns_query_bytes(&["google.com", "second.nord"], QueryType::A);
        let packet = parse_dns_query_packet(&bytes).expect("parse should succeed");
        let query = find_nord_query(&packet)
            .unwrap()
            .expect("should have nord query");
        assert_eq!(query.get_qname_parsed(), "second.nord");
    }

    #[test]
    fn nord_query_with_another_opcode_or_an_invalid_name_is_an_error() {
        // opcode STATUS
        let mut bytes = build_dns_query_bytes(&["test.nord"], QueryType::A);
        bytes[2] |= 2 << 3;
        let packet = parse_dns_query_packet(&bytes).unwrap();
        assert_eq!(
            find_nord_query(&packet).err(),
            Some(DnsParseError::UnsupportedOpcode)
        );

        // a 64 byte label under nord
        let mut bytes = REQUEST_ID.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&name(&[&"a".repeat(64), "nord"]));
        bytes.extend_from_slice(&[0, 1, 0, 1]);
        let packet = parse_dns_query_packet(&bytes).unwrap();
        assert_eq!(
            find_nord_query(&packet).err(),
            Some(DnsParseError::InvalidName)
        );
    }

    #[test]
    fn parse_zero_queries() {
        let mut bytes = build_dns_query_bytes(&["test.nord"], QueryType::A);
        // patch QDCOUNT=0.
        bytes[4] = 0;
        bytes[5] = 0;

        let err = parse_dns_query_packet(&bytes).unwrap_err();
        assert_eq!(err, DnsParseError::NoQueries);
    }

    #[test]
    fn parse_packet_too_short() {
        assert_eq!(
            parse_dns_query_packet(&[]),
            Err(DnsParseError::PacketTooShort)
        );
        assert_eq!(
            parse_dns_query_packet(&[0; 2]),
            Err(DnsParseError::PacketTooShort)
        );
    }

    #[test]
    fn parse_response_packet_rejected() {
        let mut bytes = build_dns_query_bytes(&["test.nord"], QueryType::A);
        // Set QR bit to response
        bytes[2] |= 0x80;
        assert_eq!(parse_dns_query_packet(&bytes), Err(DnsParseError::NotQuery));
    }

    #[test]
    fn parse_opcode() {
        let mut bytes = build_dns_query_bytes(&["test.nord"], QueryType::A);
        // Set opcode to 2 (Status) while keeping QR=0
        bytes[2] = (bytes[2] & 0x80) | (2 << 3);
        let packet = parse_dns_query_packet(&bytes).unwrap();
        assert_eq!(packet.get_opcode(), Opcodes::ServerStatusRequest);
    }

    #[test]
    fn test_nord_name() {
        assert!(is_nord_name("test.nord"));
        assert!(is_nord_name("test.nord."));
        assert!(is_nord_name("TeSt.NoRd"));

        assert!(is_nord_name("nord"));
        assert!(is_nord_name("nord."));

        assert!(!is_nord_name("test.nordsec.com"));
        assert!(!is_nord_name("test.nord.com"));
        assert!(!is_nord_name("test.nordsec"));
        assert!(!is_nord_name("testnord"));
        assert!(!is_nord_name(""));
        assert!(!is_nord_name("."));
    }
}
