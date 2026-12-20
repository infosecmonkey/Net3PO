//! Lookup tables for wireless troubleshooting: IEEE 802.11 reason codes
//! (deauthentication, disassociation) and status codes (authentication,
//! association), EAP method types, TLS alerts seen inside EAP-TLS/PEAP, and
//! Microsoft NPS reason codes. Searchable by number or text.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Reason,
    Status,
    EapType,
    TlsAlert,
    Nps,
}

impl Kind {
    fn keyword(self) -> &'static str {
        match self {
            Kind::Reason => "reason",
            Kind::Status => "status",
            Kind::EapType => "eap",
            Kind::TlsAlert => "tls",
            Kind::Nps => "nps",
        }
    }
}

/// (code, meaning from the standard or vendor doc, practical hint or "").
type Row = (u16, &'static str, &'static str);

/// IEEE 802.11-2020 Table 9-49, reason codes.
const REASONS: &[Row] = &[
    (
        1,
        "Unspecified reason",
        "Generic. Check the AP or controller log for the real cause.",
    ),
    (
        2,
        "Previous authentication no longer valid",
        "Often an expired session or the client roamed and came back. Common after AP reboots.",
    ),
    (
        3,
        "Deauthenticated because sending STA is leaving (or has left) IBSS or ESS",
        "Normal when sent by the client (Wi-Fi turned off, sleep). From the AP: the AP or SSID went down or the client was kicked.",
    ),
    (
        4,
        "Disassociated due to inactivity",
        "Idle timeout. Normal for sleeping devices; tune the idle timeout if clients complain.",
    ),
    (
        5,
        "Disassociated because AP is unable to handle all currently associated STAs",
        "AP client limit reached.",
    ),
    (
        6,
        "Class 2 frame received from nonauthenticated STA",
        "Client sent data before authenticating, usually after the AP forgot it (reboot, roam, timeout).",
    ),
    (
        7,
        "Class 3 frame received from nonassociated STA",
        "Client sent data the AP does not think it is associated for. Common after a failed roam or AP restart.",
    ),
    (
        8,
        "Disassociated because sending STA is leaving (or has left) BSS",
        "Client roaming or leaving. Normal from the client side.",
    ),
    (
        9,
        "STA requesting (re)association is not authenticated with responding STA",
        "",
    ),
    (
        10,
        "Disassociated because the information in the Power Capability element is unacceptable",
        "",
    ),
    (
        11,
        "Disassociated because the information in the Supported Channels element is unacceptable",
        "",
    ),
    (
        12,
        "Disassociated due to BSS transition management",
        "802.11v steering: the AP asked the client to move.",
    ),
    (
        13,
        "Invalid element, i.e., an element defined in this standard for which the content does not meet the specifications",
        "Malformed element from the client. Driver bug or interop issue.",
    ),
    (
        14,
        "Message integrity code (MIC) failure",
        "TKIP MIC failure. Two in 60 seconds trigger countermeasures. Move off TKIP.",
    ),
    (
        15,
        "4-way handshake timeout",
        "Classic wrong pre-shared key, or frames lost during the handshake (weak signal, roaming).",
    ),
    (
        16,
        "Group key handshake timeout",
        "Client did not answer a group key update. Often a sleeping or out-of-range client.",
    ),
    (
        17,
        "Element in 4-way handshake different from (Re)Association Request/Probe Response/Beacon frame",
        "RSN element mismatch: AP and client disagree on security settings. Check for a downgrade attack or a config change.",
    ),
    (
        18,
        "Invalid group cipher",
        "Cipher mismatch between client and SSID.",
    ),
    (
        19,
        "Invalid pairwise cipher",
        "Cipher mismatch, such as a TKIP-only client on a CCMP-only SSID.",
    ),
    (
        20,
        "Invalid AKMP",
        "Key management mismatch, such as a WPA2-only client on a WPA3-only SSID.",
    ),
    (21, "Unsupported RSNE version", ""),
    (
        22,
        "Invalid RSNE capabilities",
        "Often PMF required on one side and not supported on the other.",
    ),
    (
        23,
        "IEEE 802.1X authentication failed",
        "RADIUS rejected the client. Check the RADIUS server log (NPS reason code, ISE failure reason).",
    ),
    (
        24,
        "Cipher suite rejected because of the security policy",
        "",
    ),
    (
        25,
        "TDLS direct-link teardown due to TDLS peer STA unreachable via the TDLS direct link",
        "",
    ),
    (26, "TDLS direct-link teardown for unspecified reason", ""),
    (
        27,
        "Disassociated because session terminated by SSP request",
        "",
    ),
    (
        28,
        "Disassociated because of lack of SSP roaming agreement",
        "",
    ),
    (
        29,
        "Requested service rejected because of SSP cipher suite or AKM requirement",
        "",
    ),
    (30, "Requested service not authorized in this location", ""),
    (
        31,
        "TS deleted because QoS AP lacks sufficient bandwidth for this QoS STA due to a change in BSS service characteristics or operational mode",
        "",
    ),
    (32, "Disassociated for unspecified, QoS-related reason", ""),
    (
        33,
        "Disassociated because QoS AP lacks sufficient bandwidth for this QoS STA",
        "",
    ),
    (
        34,
        "Disassociated because excessive number of frames need to be acknowledged, but are not acknowledged due to AP transmissions and/or poor channel conditions",
        "Poor RF: client out of range or heavy interference. Check signal and retries.",
    ),
    (
        35,
        "Disassociated because STA is transmitting outside the limits of its TXOPs",
        "",
    ),
    (
        36,
        "Requested from peer STA as the STA is leaving the BSS (or resetting)",
        "",
    ),
    (
        37,
        "Requested from peer STA as it does not want to use the mechanism",
        "",
    ),
    (
        38,
        "Requested from peer STA as the STA received frames using the mechanism for which a setup is required",
        "",
    ),
    (39, "Requested from peer STA due to timeout", ""),
    (
        45,
        "Peer STA does not support the requested cipher suite",
        "",
    ),
    (
        46,
        "Disassociated because authorized access limit reached",
        "",
    ),
    (47, "Disassociated due to external service requirements", ""),
    (48, "Invalid FT Action frame count", ""),
    (
        49,
        "Invalid pairwise master key identifier (PMKID)",
        "Cached key (PMKSA or OKC) the AP does not have. The client should fall back to a full 802.1X authentication.",
    ),
    (
        50,
        "Invalid MDE",
        "802.11r mobility domain mismatch between APs or SSID settings.",
    ),
    (
        51,
        "Invalid FTE",
        "802.11r fast transition element problem: FT key or R0/R1 key holder mismatch.",
    ),
    (52, "Mesh peering canceled for unknown reasons", ""),
    (
        53,
        "The mesh STA has reached the supported maximum number of peer mesh STAs",
        "",
    ),
    (
        54,
        "The received information violates the Mesh Configuration policy configured in the mesh STA profile",
        "",
    ),
    (
        55,
        "The mesh STA has received a Mesh Peering Close frame requesting to close the mesh peering",
        "",
    ),
    (
        56,
        "The mesh STA has resent dot11MeshMaxRetries Mesh Peering Open frames, without receiving a Mesh Peering Confirm frame",
        "",
    ),
    (
        57,
        "The confirmTimer for the mesh peering instance times out",
        "",
    ),
    (
        58,
        "The mesh STA fails to unwrap the GTK or the values in the wrapped contents do not match",
        "",
    ),
    (
        59,
        "The mesh STA receives inconsistent information about the mesh parameters between mesh peering Management frames",
        "",
    ),
    (
        60,
        "The mesh STA fails the authenticated mesh peering exchange because of failure in selecting either the pairwise ciphersuite or group ciphersuite",
        "",
    ),
    (
        61,
        "The mesh STA does not have proxy information for this external destination",
        "",
    ),
    (
        62,
        "The mesh STA does not have forwarding information for this destination",
        "",
    ),
    (
        63,
        "The mesh STA determines that the link to the next hop of an active path in its forwarding information is no longer usable",
        "",
    ),
    (
        64,
        "The Deauthentication frame was sent because the MAC address of the STA already exists in the mesh BSS",
        "",
    ),
    (
        65,
        "The mesh STA performs channel switch to meet regulatory requirements",
        "",
    ),
    (
        66,
        "The mesh STA performs channel switching with unspecified reason",
        "",
    ),
];

/// IEEE 802.11-2020 Table 9-50, status codes.
const STATUSES: &[Row] = &[
    (0, "Successful", ""),
    (
        1,
        "Unspecified failure",
        "Generic. Check the AP or controller log.",
    ),
    (
        2,
        "TDLS wakeup schedule rejected but alternative schedule provided",
        "",
    ),
    (3, "TDLS wakeup schedule rejected", ""),
    (5, "Security disabled", ""),
    (6, "Unacceptable lifetime", ""),
    (7, "Not in same BSS", ""),
    (
        10,
        "Cannot support all requested capabilities in the Capability Information field",
        "Capability mismatch, such as a client without short slot time support on a BSS that requires it.",
    ),
    (
        11,
        "Reassociation denied due to inability to confirm that association exists",
        "Client tried to reassociate (roam) to an AP that has no record of it. Usually followed by a fresh association.",
    ),
    (
        12,
        "Association denied due to reason outside the scope of this standard",
        "Vendor policy: MAC filter, band steering, load balancing, client limit. Check the controller.",
    ),
    (
        13,
        "Responding STA does not support the specified authentication algorithm",
        "Authentication type mismatch, such as Open System vs SAE (WPA3) or FT.",
    ),
    (
        14,
        "Received an Authentication frame with authentication transaction sequence number out of expected sequence",
        "",
    ),
    (
        15,
        "Authentication rejected because of challenge failure",
        "Shared key (WEP) authentication failed.",
    ),
    (
        16,
        "Authentication rejected due to timeout waiting for next frame in sequence",
        "",
    ),
    (
        17,
        "Association denied because AP is unable to handle additional associated STAs",
        "AP or SSID client limit reached.",
    ),
    (
        18,
        "Association denied due to requesting STA not supporting all of the data rates in the BSSBasicRateSet parameter",
        "Basic (mandatory) rates set higher than an older client supports.",
    ),
    (
        19,
        "Association denied due to requesting STA not supporting the short preamble option",
        "",
    ),
    (
        22,
        "Association request rejected because Spectrum Management capability is required",
        "",
    ),
    (
        23,
        "Association request rejected because the information in the Power Capability element is unacceptable",
        "",
    ),
    (
        24,
        "Association request rejected because the information in the Supported Channels element is unacceptable",
        "",
    ),
    (
        25,
        "Association denied due to requesting STA not supporting the Short Slot Time option",
        "",
    ),
    (
        27,
        "Association denied because the requesting STA does not support HT features",
        "SSID requires 802.11n or newer.",
    ),
    (
        28,
        "R0KH unreachable",
        "802.11r: the AP could not reach the R0 key holder (controller or original AP).",
    ),
    (
        29,
        "Association denied because the requesting STA does not support the phased coexistence operation (PCO) transition time required by the AP",
        "",
    ),
    (
        30,
        "Association request rejected temporarily; try again later",
        "PMF (802.11w): the AP still has a protected association for this client and is checking it with an SA Query. Normal during reconnects.",
    ),
    (
        31,
        "Robust management frame policy violation",
        "PMF required on one side and not supported or not enabled on the other.",
    ),
    (32, "Unspecified, QoS-related failure", ""),
    (
        33,
        "Association denied because QoS AP or PCP has insufficient bandwidth to handle another QoS STA",
        "",
    ),
    (
        34,
        "Association denied due to excessive frame loss rates and/or poor conditions on current operating channel",
        "",
    ),
    (
        35,
        "Association (with QoS BSS) denied because the requesting STA does not support the QoS facility",
        "",
    ),
    (37, "The request has been declined", ""),
    (
        38,
        "The request has not been successful as one or more parameters have invalid values",
        "",
    ),
    (
        39,
        "The allocation or TS has not been created because the request cannot be honored; however, a suggested TSPEC is provided",
        "",
    ),
    (
        40,
        "Invalid element, i.e., an element defined in this standard for which the content does not meet the specifications",
        "Malformed element in the client's request.",
    ),
    (41, "Invalid group cipher", "Cipher mismatch."),
    (42, "Invalid pairwise cipher", "Cipher mismatch."),
    (
        43,
        "Invalid AKMP",
        "Key management mismatch, such as WPA2-PSK vs SAE or 802.1X vs PSK.",
    ),
    (44, "Unsupported RSNE version", ""),
    (
        45,
        "Invalid RSNE capabilities",
        "Often a PMF capability mismatch.",
    ),
    (46, "Cipher suite rejected because of security policy", ""),
    (
        47,
        "The TS or allocation has not been created; however, the HC or PCP might be capable of creating it after the time indicated in the TS Delay element",
        "",
    ),
    (48, "Direct link is not allowed in the BSS by policy", ""),
    (49, "The Destination STA is not present within this BSS", ""),
    (50, "The Destination STA is not a QoS STA", ""),
    (
        51,
        "Association denied because the listen interval is too large",
        "",
    ),
    (52, "Invalid FT Action frame count", ""),
    (
        53,
        "Invalid pairwise master key identifier (PMKID)",
        "AP does not have the cached key the client offered. Client should do a full authentication.",
    ),
    (54, "Invalid MDE", "802.11r mobility domain mismatch."),
    (
        55,
        "Invalid FTE",
        "802.11r fast transition element problem.",
    ),
    (
        56,
        "Requested TCLAS processing is not supported by the AP or PCP",
        "",
    ),
    (
        57,
        "The AP or PCP has insufficient TCLAS processing resources to satisfy the request",
        "",
    ),
    (
        58,
        "The TS has not been created because the request cannot be honored; however, the HC or PCP suggests that the STA transition to a different BSS",
        "",
    ),
    (59, "GAS Advertisement Protocol not supported", ""),
    (60, "No outstanding GAS request", ""),
    (
        61,
        "GAS Response not received from the Advertisement Server",
        "",
    ),
    (62, "STA timed out waiting for GAS Query Response", ""),
    (
        63,
        "LARGE GAS Response is larger than query response length limit",
        "",
    ),
    (
        64,
        "Request refused because home network does not support request",
        "",
    ),
    (
        65,
        "Advertisement Server in the network is not currently reachable",
        "",
    ),
    (
        67,
        "Request refused due to permissions received via SSPN interface",
        "",
    ),
    (
        68,
        "Request refused because the AP or PCP does not support unauthenticated access",
        "",
    ),
    (72, "Invalid contents of RSNE", ""),
    (73, "U-APSD coexistence is not supported", ""),
    (74, "Requested U-APSD coexistence mode is not supported", ""),
    (
        75,
        "Requested Interval/Duration value cannot be supported with U-APSD coexistence",
        "",
    ),
    (
        76,
        "Authentication is rejected because an anti-clogging token is required",
        "WPA3-SAE under load: the AP asks for a token first. Normal if the client retries and succeeds.",
    ),
    (
        77,
        "Authentication is rejected because the offered finite cyclic group is not supported",
        "SAE group mismatch. The client normally retries with another group (19 is mandatory).",
    ),
    (
        78,
        "The TBTT adjustment request has not been successful because the STA could not find an alternative TBTT",
        "",
    ),
    (79, "Transmission failure", ""),
    (
        82,
        "Rejected with suggested BSS transition",
        "802.11v: the AP refused and suggested another AP.",
    ),
    (
        126,
        "SAE hash-to-element: the AP requires H2E (status code SAE_HASH_TO_ELEMENT)",
        "Used with WPA3-SAE H2E, mandatory in 6 GHz. Client must support H2E.",
    ),
    (
        127,
        "SAE-PK (status code SAE_PK)",
        "WPA3 SAE public key mode.",
    ),
];

/// IANA EAP method types.
const EAP_TYPES: &[Row] = &[
    (
        1,
        "Identity",
        "Outer identity. With PEAP or TTLS it is often anonymous.",
    ),
    (2, "Notification", ""),
    (
        3,
        "Legacy Nak",
        "Client refused the offered method and named the one it wants. Method mismatch between supplicant and RADIUS policy.",
    ),
    (
        4,
        "MD5-Challenge",
        "No key material; not usable for WPA2/WPA3 Enterprise.",
    ),
    (6, "Generic Token Card (GTC)", ""),
    (13, "EAP-TLS", "Certificate on both sides."),
    (17, "LEAP (Cisco)", "Weak, avoid."),
    (18, "EAP-SIM", ""),
    (21, "EAP-TTLS", ""),
    (23, "EAP-AKA", ""),
    (25, "PEAP", "Server certificate, inner MSCHAPv2 or EAP-TLS."),
    (26, "MSCHAPv2 (inner method)", ""),
    (43, "EAP-FAST", ""),
    (50, "EAP-AKA'", ""),
    (52, "EAP-pwd", ""),
    (55, "TEAP", ""),
    (254, "Expanded types", ""),
];

/// TLS alert descriptions (RFC 8446 and earlier), as seen inside EAP-TLS,
/// PEAP and TTLS. Who sends the alert tells which side rejected the other.
const TLS_ALERTS: &[Row] = &[
    (0, "close_notify", ""),
    (10, "unexpected_message", ""),
    (20, "bad_record_mac", ""),
    (
        22,
        "record_overflow",
        "Often an EAP fragmentation or MTU problem between AP and RADIUS.",
    ),
    (
        40,
        "handshake_failure",
        "No common cipher suite or TLS version.",
    ),
    (
        42,
        "bad_certificate",
        "The certificate is corrupt or its signature does not verify.",
    ),
    (
        43,
        "unsupported_certificate",
        "Key type or extension the peer does not accept, such as missing Client or Server Authentication EKU.",
    ),
    (44, "certificate_revoked", "Revoked by its CA."),
    (
        45,
        "certificate_expired",
        "Expired or not yet valid. Check dates and the clock on both sides.",
    ),
    (
        46,
        "certificate_unknown",
        "Generic rejection. From a client: it does not trust the RADIUS server certificate (pick the right CA in the profile).",
    ),
    (47, "illegal_parameter", ""),
    (
        48,
        "unknown_ca",
        "Sender does not trust the CA that issued the peer's certificate. Install the root or intermediate.",
    ),
    (49, "access_denied", ""),
    (50, "decode_error", ""),
    (51, "decrypt_error", ""),
    (
        70,
        "protocol_version",
        "TLS version mismatch, such as a client that only allows TLS 1.2 and a server that only allows 1.3, or the reverse.",
    ),
    (71, "insufficient_security", ""),
    (80, "internal_error", ""),
    (86, "inappropriate_fallback", ""),
    (
        90,
        "user_canceled",
        "User dismissed a certificate prompt on the client.",
    ),
    (109, "missing_extension", ""),
    (110, "unsupported_extension", ""),
    (112, "unrecognized_name", ""),
    (
        113,
        "bad_certificate_status_response",
        "OCSP stapling problem.",
    ),
    (
        116,
        "certificate_required",
        "TLS 1.3: the server asked for a client certificate and got none. Check the client has a certificate for EAP-TLS.",
    ),
];

/// Microsoft NPS (Network Policy Server) reason codes from event 6273.
const NPS: &[Row] = &[
    (0, "IAS_SUCCESS", "Access granted."),
    (
        16,
        "Authentication failed due to a user credentials mismatch",
        "Wrong user name or password, or the account is locked.",
    ),
    (
        22,
        "The client could not be authenticated because the EAP type cannot be processed by the server",
        "EAP method in the network policy does not match the client.",
    ),
    (
        23,
        "An error occurred during the Network Policy Server use of the Extensible Authentication Protocol (EAP)",
        "Often a certificate problem: client does not trust the NPS certificate, or the NPS certificate is missing or expired.",
    ),
    (
        48,
        "The connection request did not match any configured network policy",
        "Policy conditions (NAS port type, group, SSID, Called-Station-ID) did not match.",
    ),
    (
        49,
        "The connection request did not match any configured connection request policy",
        "",
    ),
    (
        65,
        "The connection attempt failed because remote access permission for the user account was denied",
        "Dial-in tab of the account set to Deny access.",
    ),
    (
        66,
        "The user attempted to use an authentication method that is not enabled on the matching network policy",
        "",
    ),
    (
        265,
        "The certificate chain was issued by an authority that is not trusted",
        "NPS does not trust the client certificate's CA.",
    ),
];

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub kind: Kind,
    pub code: u16,
    pub meaning: &'static str,
    pub hint: &'static str,
}

fn tables() -> [(Kind, &'static [Row]); 5] {
    [
        (Kind::Reason, REASONS),
        (Kind::Status, STATUSES),
        (Kind::EapType, EAP_TYPES),
        (Kind::TlsAlert, TLS_ALERTS),
        (Kind::Nps, NPS),
    ]
}

/// Every entry of one kind, or of all kinds.
pub fn list(kind: Option<Kind>) -> Vec<Entry> {
    tables()
        .into_iter()
        .filter(|(k, _)| kind.is_none_or(|x| x == *k))
        .flat_map(|(k, rows)| {
            rows.iter().map(move |(code, meaning, hint)| Entry {
                kind: k,
                code: *code,
                meaning,
                hint,
            })
        })
        .collect()
}

/// Search by number (`15`, `reason 15`, `status 77`, `0x0f`) or by words
/// (`handshake`, `pmkid`). `kind` narrows the search.
pub fn search(query: &str, kind: Option<Kind>) -> Vec<Entry> {
    let q: String = query.trim().to_lowercase().chars().take(100).collect();
    if q.is_empty() {
        return list(kind);
    }
    let mut kind = kind;
    let mut rest = q.as_str();
    for (k, _) in tables() {
        if let Some(r) = rest.strip_prefix(k.keyword())
            && (r.is_empty() || r.starts_with([' ', ':', '=']))
        {
            kind = Some(k);
            rest = r.trim_start_matches([' ', ':', '=']).trim();
            break;
        }
    }
    let number = rest
        .strip_prefix("0x")
        .map(|h| u16::from_str_radix(h, 16).ok())
        .unwrap_or_else(|| rest.parse::<u16>().ok());
    let all = list(kind);
    if let Some(n) = number {
        return all.into_iter().filter(|e| e.code == n).collect();
    }
    if rest.is_empty() {
        return all;
    }
    let words: Vec<&str> = rest.split_whitespace().collect();
    all.into_iter()
        .filter(|e| {
            let hay = format!("{} {}", e.meaning, e.hint).to_lowercase();
            words.iter().all(|w| hay.contains(w))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookups() {
        let r = search("15", None);
        assert!(
            r.iter()
                .any(|e| e.kind == Kind::Reason && e.meaning == "4-way handshake timeout")
        );
        assert!(r.iter().any(|e| e.kind == Kind::Status));
        let r = search("reason 15", None);
        assert_eq!(r.len(), 1);
        let r = search("status 0x4d", None);
        assert_eq!(r[0].code, 77);
        let r = search("tls 48", None);
        assert_eq!(r[0].meaning, "unknown_ca");
        let r = search("pmkid", None);
        assert_eq!(r.iter().filter(|e| e.code == 49 || e.code == 53).count(), 2);
        assert!(search("4-way handshake", Some(Kind::Reason)).len() >= 2);
        assert_eq!(search("", Some(Kind::Nps)).len(), NPS.len());
        assert!(search("zzzz", None).is_empty());
    }

    #[test]
    fn tables_are_sorted_and_unique() {
        for (_, rows) in tables() {
            for w in rows.windows(2) {
                assert!(w[0].0 < w[1].0, "{} then {}", w[0].0, w[1].0);
            }
        }
    }
}
