//! SDP parser (RFC 8866) for offer/answer review: media lines, codecs with
//! rtpmap and fmtp, ptime, DTMF (telephone-event), direction and connection
//! address. Bounded: at most 16 media sections, 64 formats per section and
//! 512 lines.

use serde::Serialize;

const MAX_MEDIA: usize = 16;
const MAX_FMTS: usize = 64;
const MAX_LINES: usize = 512;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Codec {
    pub pt: u8,
    pub name: String,
    pub rate: u32,
    pub channels: Option<u8>,
    pub fmtp: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Media {
    /// audio, video, image (T.38) ...
    pub kind: String,
    pub port: u16,
    pub proto: String,
    /// Connection address (media level, else session level).
    pub addr: Option<String>,
    pub codecs: Vec<Codec>,
    pub ptime: Option<u32>,
    pub maxptime: Option<u32>,
    /// sendrecv, sendonly, recvonly or inactive (default sendrecv).
    pub direction: String,
    /// Payload type of telephone-event (RFC 4733 DTMF), when offered.
    pub dtmf_pt: Option<u8>,
    /// SRTP keys offered (a=crypto) or DTLS-SRTP (a=fingerprint / SAVP).
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Sdp {
    pub origin: String,
    pub media: Vec<Media>,
}

/// Name and clock rate of a static payload type (RFC 3551).
pub fn static_pt(pt: u8) -> Option<(&'static str, u32)> {
    Some(match pt {
        0 => ("PCMU", 8000),
        3 => ("GSM", 8000),
        4 => ("G723", 8000),
        5 => ("DVI4", 8000),
        6 => ("DVI4", 16000),
        7 => ("LPC", 8000),
        8 => ("PCMA", 8000),
        9 => ("G722", 8000),
        10 | 11 => ("L16", 44100),
        12 => ("QCELP", 8000),
        13 => ("CN", 8000),
        14 => ("MPA", 90000),
        15 => ("G728", 8000),
        16 => ("DVI4", 11025),
        17 => ("DVI4", 22050),
        18 => ("G729", 8000),
        25 => ("CelB", 90000),
        26 => ("JPEG", 90000),
        28 => ("nv", 90000),
        31 => ("H261", 90000),
        32 => ("MPV", 90000),
        33 => ("MP2T", 90000),
        34 => ("H263", 90000),
        _ => return None,
    })
}

impl Media {
    #[cfg(test)]
    pub fn codec(&self, pt: u8) -> Option<&Codec> {
        self.codecs.iter().find(|c| c.pt == pt)
    }

    /// Voice codecs, without DTMF events and comfort noise.
    pub fn voice_codecs(&self) -> impl Iterator<Item = &Codec> {
        self.codecs.iter().filter(|c| !is_aux(&c.name))
    }

    /// On hold: sendonly, inactive, or the old c=0.0.0.0 form.
    pub fn on_hold(&self) -> bool {
        self.direction == "sendonly"
            || self.direction == "inactive"
            || self.addr.as_deref() == Some("0.0.0.0")
    }
}

/// a=rtpmap: payload type, encoding name, clock rate, channels.
type RtpMap = (u8, String, u32, Option<u8>);

fn is_aux(name: &str) -> bool {
    name.eq_ignore_ascii_case("telephone-event") || name.eq_ignore_ascii_case("CN")
}

/// Parse an SDP body. Unknown or bad lines are skipped.
pub fn parse(text: &str) -> Sdp {
    let mut sdp = Sdp::default();
    let mut session_addr: Option<String> = None;
    let mut session_dir: Option<String> = None;
    let mut rtpmaps: Vec<Vec<RtpMap>> = Vec::new();
    let mut fmtps: Vec<Vec<(u8, String)>> = Vec::new();
    let mut fmts: Vec<Vec<u8>> = Vec::new();
    for line in text.lines().take(MAX_LINES) {
        let line = line.trim_end_matches('\r');
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        let in_media = !sdp.media.is_empty();
        match k {
            "o" => sdp.origin = v.chars().take(200).collect(),
            "c" => {
                // c=IN IP4 192.0.2.10[/ttl]
                let addr = v
                    .split_whitespace()
                    .nth(2)
                    .map(|a| a.split('/').next().unwrap_or(a).to_string());
                if let Some(m) = sdp.media.last_mut() {
                    m.addr = addr;
                } else {
                    session_addr = addr;
                }
            }
            "m" => {
                if sdp.media.len() >= MAX_MEDIA {
                    break;
                }
                let mut it = v.split_whitespace();
                let kind = it.next().unwrap_or("").to_string();
                let port = it
                    .next()
                    .and_then(|p| p.split('/').next())
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(0);
                let proto = it.next().unwrap_or("").to_string();
                let list: Vec<u8> = it.take(MAX_FMTS).filter_map(|f| f.parse().ok()).collect();
                let encrypted = proto.contains("SAVP");
                sdp.media.push(Media {
                    kind,
                    port,
                    proto,
                    encrypted,
                    ..Default::default()
                });
                fmts.push(list);
                rtpmaps.push(Vec::new());
                fmtps.push(Vec::new());
            }
            "a" => {
                let (name, val) = v.split_once(':').unwrap_or((v, ""));
                match name {
                    "sendrecv" | "sendonly" | "recvonly" | "inactive" => {
                        if let Some(m) = sdp.media.last_mut() {
                            m.direction = name.to_string();
                        } else {
                            session_dir = Some(name.to_string());
                        }
                    }
                    "rtpmap" if in_media => {
                        let (pt, enc) = val.split_once(' ').unwrap_or((val, ""));
                        let Ok(pt) = pt.trim().parse::<u8>() else {
                            continue;
                        };
                        let mut parts = enc.trim().split('/');
                        let name = parts.next().unwrap_or("").chars().take(40).collect();
                        let rate = parts.next().and_then(|r| r.parse().ok()).unwrap_or(8000);
                        let ch = parts.next().and_then(|c| c.parse().ok());
                        if let Some(r) = rtpmaps.last_mut()
                            && r.len() < MAX_FMTS
                        {
                            r.push((pt, name, rate, ch));
                        }
                    }
                    "fmtp" if in_media => {
                        let (pt, params) = val.split_once(' ').unwrap_or((val, ""));
                        if let (Ok(pt), Some(f)) = (pt.trim().parse::<u8>(), fmtps.last_mut())
                            && f.len() < MAX_FMTS
                        {
                            f.push((pt, params.trim().chars().take(200).collect()));
                        }
                    }
                    "ptime" if in_media => {
                        if let Some(m) = sdp.media.last_mut() {
                            m.ptime = val.trim().parse::<f32>().ok().map(|x| x as u32);
                        }
                    }
                    "maxptime" if in_media => {
                        if let Some(m) = sdp.media.last_mut() {
                            m.maxptime = val.trim().parse::<f32>().ok().map(|x| x as u32);
                        }
                    }
                    "crypto" | "fingerprint" => {
                        if let Some(m) = sdp.media.last_mut() {
                            m.encrypted = true;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    for (i, m) in sdp.media.iter_mut().enumerate() {
        if m.addr.is_none() {
            m.addr = session_addr.clone();
        }
        if m.direction.is_empty() {
            m.direction = session_dir.clone().unwrap_or_else(|| "sendrecv".into());
        }
        for &pt in &fmts[i] {
            let (name, rate, channels) = match rtpmaps[i].iter().find(|r| r.0 == pt) {
                Some(r) => (r.1.clone(), r.2, r.3),
                None => match static_pt(pt) {
                    Some((n, r)) => (n.to_string(), r, None),
                    None => (format!("PT {pt}"), 8000, None),
                },
            };
            let fmtp = fmtps[i].iter().find(|f| f.0 == pt).map(|f| f.1.clone());
            if name.eq_ignore_ascii_case("telephone-event") && m.dtmf_pt.is_none() {
                m.dtmf_pt = Some(pt);
            }
            m.codecs.push(Codec {
                pt,
                name,
                rate,
                channels,
                fmtp,
            });
        }
    }
    sdp
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Mismatch {
    /// "fail", "warn" or "info".
    pub severity: String,
    pub text: String,
}

fn mm(sev: &str, text: String) -> Mismatch {
    Mismatch {
        severity: sev.into(),
        text,
    }
}

/// Compare an offer with its answer, media section by section.
pub fn compare(offer: &Sdp, answer: &Sdp) -> Vec<Mismatch> {
    let mut out = Vec::new();
    for (i, o) in offer.media.iter().enumerate() {
        let Some(a) = answer.media.get(i) else {
            out.push(mm(
                "warn",
                format!("{} stream {} has no answer line", o.kind, i + 1),
            ));
            continue;
        };
        let what = if offer.media.len() > 1 {
            format!("{} (m-line {})", o.kind, i + 1)
        } else {
            o.kind.clone()
        };
        if a.port == 0 && o.port != 0 {
            out.push(mm(
                "warn",
                format!("{what}: rejected in the answer (port 0)"),
            ));
            continue;
        }
        if o.kind == "audio" {
            let common = o.voice_codecs().any(|x| {
                a.voice_codecs().any(|y| {
                    x.name.eq_ignore_ascii_case(&y.name) && (x.rate == y.rate || y.rate == 0)
                })
            });
            if !common {
                out.push(mm("fail", format!("{what}: no common voice codec")));
            }
            match (o.ptime, a.ptime) {
                (Some(x), Some(y)) if x != y => out.push(mm(
                    "warn",
                    format!("{what}: ptime differs (offer {x} ms, answer {y} ms)"),
                )),
                _ => {}
            }
            match (o.dtmf_pt, a.dtmf_pt) {
                (Some(_), None) => out.push(mm(
                    "warn",
                    format!("{what}: offer has telephone-event, answer does not; DTMF likely falls back to SIP INFO or in-band"),
                )),
                (None, Some(_)) => out.push(mm(
                    "warn",
                    format!("{what}: answer has telephone-event, offer does not"),
                )),
                (None, None) => out.push(mm(
                    "info",
                    format!("{what}: no telephone-event on either side; DTMF must be SIP INFO or in-band"),
                )),
                (Some(x), Some(y)) if x != y => out.push(mm(
                    "info",
                    format!("{what}: telephone-event PT differs (offer {x}, answer {y})"),
                )),
                _ => {}
            }
        }
        if o.on_hold() || a.on_hold() {
            out.push(mm(
                "info",
                format!(
                    "{what}: hold or inactive (offer {}, answer {})",
                    o.direction, a.direction
                ),
            ));
        }
        if o.encrypted != a.encrypted {
            out.push(mm(
                "warn",
                format!("{what}: SRTP on one side only ({} vs {})", o.proto, a.proto),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const OFFER: &str = "v=0\r\n\
o=alice 2890844526 2890844526 IN IP4 192.0.2.10\r\n\
s=-\r\n\
c=IN IP4 192.0.2.10\r\n\
t=0 0\r\n\
m=audio 49170 RTP/AVP 0 8 18 101\r\n\
a=rtpmap:101 telephone-event/8000\r\n\
a=fmtp:101 0-16\r\n\
a=fmtp:18 annexb=no\r\n\
a=ptime:20\r\n\
a=sendrecv\r\n";

    #[test]
    fn parses_offer() {
        let s = parse(OFFER);
        assert_eq!(s.media.len(), 1);
        let m = &s.media[0];
        assert_eq!(m.kind, "audio");
        assert_eq!(m.port, 49170);
        assert_eq!(m.addr.as_deref(), Some("192.0.2.10"));
        assert_eq!(m.ptime, Some(20));
        assert_eq!(m.direction, "sendrecv");
        assert_eq!(m.dtmf_pt, Some(101));
        let names: Vec<_> = m.codecs.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["PCMU", "PCMA", "G729", "telephone-event"]);
        assert_eq!(m.codec(18).unwrap().fmtp.as_deref(), Some("annexb=no"));
        assert!(!m.encrypted);
    }

    #[test]
    fn media_level_overrides_and_opus() {
        let s = parse(
            "v=0\nc=IN IP4 198.51.100.1\na=sendonly\nm=audio 4000 RTP/SAVP 111\nc=IN IP4 198.51.100.2/127\na=rtpmap:111 opus/48000/2\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:x\nm=video 0 RTP/AVP 96\n",
        );
        assert_eq!(s.media.len(), 2);
        let a = &s.media[0];
        assert_eq!(a.addr.as_deref(), Some("198.51.100.2"));
        assert_eq!(a.direction, "sendonly");
        assert!(a.on_hold());
        assert!(a.encrypted);
        assert_eq!(a.codecs[0].name, "opus");
        assert_eq!(a.codecs[0].rate, 48000);
        assert_eq!(a.codecs[0].channels, Some(2));
        assert_eq!(s.media[1].codecs[0].name, "PT 96");
    }

    #[test]
    fn compare_offer_answer() {
        let offer = parse(OFFER);
        let ok = parse(
            "v=0\nc=IN IP4 198.51.100.20\nm=audio 30000 RTP/AVP 0 101\na=rtpmap:101 telephone-event/8000\na=ptime:20\n",
        );
        assert!(compare(&offer, &ok).is_empty());
        let bad =
            parse("v=0\nc=IN IP4 198.51.100.20\nm=audio 30000 RTP/AVP 9\na=ptime:30\na=inactive\n");
        let r = compare(&offer, &bad);
        let texts: Vec<_> = r.iter().map(|m| m.text.as_str()).collect();
        assert!(
            texts.iter().any(|t| t.contains("no common voice codec")),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t.contains("ptime differs")));
        assert!(texts.iter().any(|t| t.contains("SIP INFO or in-band")));
        assert!(texts.iter().any(|t| t.contains("hold")));
        let rejected = parse("v=0\nm=audio 0 RTP/AVP 0\n");
        assert!(compare(&offer, &rejected)[0].text.contains("rejected"));
    }

    #[test]
    fn garbage_is_harmless() {
        let s = parse("m=\nm=audio x\na=rtpmap:\na=rtpmap:999 x\nc=\n=\n\u{0}");
        assert_eq!(s.media.len(), 2);
        let big: String = (0..2000)
            .map(|i| format!("m=audio {i} RTP/AVP 0\n"))
            .collect();
        assert_eq!(parse(&big).media.len(), MAX_MEDIA);
    }
}
