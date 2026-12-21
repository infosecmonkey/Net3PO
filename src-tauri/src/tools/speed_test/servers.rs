//! Pre-defined servers, and parsers for the two server lists fetched at run
//! time (LibreSpeed public servers, M-Lab locate).

use serde::Deserialize;

use super::core::{Kind, MAX_NAME, MAX_URL, Server};

/// Public LibreSpeed server list (fetched only when the user asks for it).
pub const LIBRESPEED_LIST: &str = "https://librespeed.org/backend-servers/servers.php";
/// M-Lab locate API: nearest NDT7 server with short-lived access tokens.
pub const MLAB_LOCATE: &str = "https://locate.measurementlab.net/v2/nearest/ndt/ndt7";
/// Cloudflare trace endpoint (public IP as Cloudflare sees it).
pub const CLOUDFLARE_TRACE: &str = "https://speed.cloudflare.com/cdn-cgi/trace";

/// Vultr looking-glass regions: (host prefix, label).
const VULTR: &[(&str, &str)] = &[
    ("nj-us", "New Jersey, US"),
    ("il-us", "Chicago, US"),
    ("ga-us", "Atlanta, US"),
    ("fl-us", "Miami, US"),
    ("tx-us", "Dallas, US"),
    ("wa-us", "Seattle, US"),
    ("sjo-ca-us", "Silicon Valley, US"),
    ("lax-ca-us", "Los Angeles, US"),
    ("hon-hi-us", "Honolulu, US"),
    ("tor-ca", "Toronto, CA"),
    ("mex-mx", "Mexico City, MX"),
    ("sao-br", "Sao Paulo, BR"),
    ("scl-cl", "Santiago, CL"),
    ("lon-gb", "London, GB"),
    ("man-uk", "Manchester, GB"),
    ("ams-nl", "Amsterdam, NL"),
    ("par-fr", "Paris, FR"),
    ("fra-de", "Frankfurt, DE"),
    ("mad-es", "Madrid, ES"),
    ("sto-se", "Stockholm, SE"),
    ("waw-pl", "Warsaw, PL"),
    ("tlv-il", "Tel Aviv, IL"),
    ("jnb-za", "Johannesburg, ZA"),
    ("del-in", "Delhi, IN"),
    ("blr-in", "Bangalore, IN"),
    ("sgp", "Singapore, SG"),
    ("sel-kor", "Seoul, KR"),
    ("syd-au", "Sydney, AU"),
    ("mel-au", "Melbourne, AU"),
];

/// OVHcloud proof files: (host, label).
const OVH: &[(&str, &str)] = &[
    ("proof.ovh.net", "Roubaix, FR"),
    ("proof.ovh.ca", "Beauharnois, CA"),
    ("proof.ovh.us", "Vint Hill, US"),
];

fn server(
    id: String,
    name: &str,
    group: &str,
    kind: Kind,
    download: String,
    upload: &str,
) -> Server {
    Server {
        id,
        name: name.into(),
        group: group.into(),
        kind,
        download,
        upload: upload.into(),
        insecure: false,
        max_streams: 0,
    }
}

/// The servers that ship with the app. M-Lab is listed but never used by
/// automatic selection (its results are published as open data).
pub fn builtin() -> Vec<Server> {
    let mut v = vec![server(
        "cloudflare".into(),
        "Cloudflare (nearest)",
        "Cloudflare",
        Kind::Cloudflare,
        "https://speed.cloudflare.com/__down".into(),
        "https://speed.cloudflare.com/__up",
    )];
    for (host, label) in OVH {
        v.push(server(
            format!("ovh-{host}"),
            label,
            "OVHcloud (download only)",
            Kind::Download,
            format!("https://{host}/files/1Gb.dat"),
            "",
        ));
    }
    for (code, label) in VULTR {
        let mut s = server(
            format!("vultr-{code}"),
            label,
            "Vultr (download only)",
            Kind::Download,
            format!("https://{code}-ping.vultr.com/vultr.com.1000MB.bin"),
            "",
        );
        // Vultr answers 503 to a second connection from the same address.
        s.max_streams = 1;
        v.push(s);
    }
    v.push(server(
        "mlab".into(),
        "M-Lab NDT7 (nearest)",
        "M-Lab",
        Kind::Mlab,
        String::new(),
        "",
    ));
    v
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LsEntry {
    #[serde(default)]
    id: serde_json::Value,
    name: String,
    server: String,
    #[serde(rename = "dlURL")]
    dl_url: String,
    #[serde(rename = "ulURL")]
    ul_url: String,
}

fn join(base: &str, rel: &str) -> String {
    let base = if let Some(rest) = base.strip_prefix("//") {
        format!("https://{rest}")
    } else {
        base.to_string()
    };
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        rel.trim_start_matches('/')
    )
}

/// Parse the LibreSpeed public server list. Bad entries are skipped.
pub fn parse_librespeed(body: &str) -> Result<Vec<Server>, String> {
    let list: Vec<serde_json::Value> = serde_json::from_str(body)
        .map_err(|e| format!("LibreSpeed list is not valid JSON: {e}"))?;
    let mut out = Vec::new();
    for v in list.into_iter().take(500) {
        let Ok(e) = serde_json::from_value::<LsEntry>(v) else {
            continue;
        };
        let download = join(&e.server, &e.dl_url);
        let upload = join(&e.server, &e.ul_url);
        let ok =
            |u: &str| u.len() <= MAX_URL && (u.starts_with("https://") || u.starts_with("http://"));
        if !ok(&download) || !ok(&upload) || e.name.trim().is_empty() {
            continue;
        }
        let name: String = e.name.trim().chars().take(MAX_NAME).collect();
        let id = match e.id {
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::String(s) => s,
            _ => name.clone(),
        };
        out.push(Server {
            id: format!("librespeed-{id}"),
            name,
            group: "LibreSpeed".into(),
            kind: Kind::Librespeed,
            download,
            upload,
            insecure: false,
            max_streams: 0,
        });
    }
    if out.is_empty() {
        return Err("the LibreSpeed list had no usable servers".into());
    }
    Ok(out)
}

/// An M-Lab server picked by the locate API.
#[derive(Debug, Clone, PartialEq)]
pub struct MlabTarget {
    pub machine: String,
    pub place: String,
    pub download: String,
    pub upload: String,
}

/// Parse the M-Lab locate reply (first, nearest result; secure URLs).
pub fn parse_locate(body: &str) -> Result<MlabTarget, String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("M-Lab locate reply is not JSON: {e}"))?;
    let r = v
        .get("results")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .ok_or("M-Lab returned no servers")?;
    let url = |k: &str| {
        r.get("urls")
            .and_then(|u| u.get(k))
            .and_then(|s| s.as_str())
            .filter(|s| s.starts_with("wss://") && s.len() <= 4096)
            .map(String::from)
    };
    let s = |p: &[&str]| {
        let mut cur = r;
        for k in p {
            cur = cur.get(k)?;
        }
        cur.as_str().map(String::from)
    };
    Ok(MlabTarget {
        machine: s(&["machine"]).unwrap_or_default(),
        place: [s(&["location", "city"]), s(&["location", "country"])]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", "),
        download: url("wss:///ndt/v7/download").ok_or("M-Lab reply has no download URL")?,
        upload: url("wss:///ndt/v7/upload").ok_or("M-Lab reply has no upload URL")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_list() {
        let b = builtin();
        assert_eq!(b[0].kind, Kind::Cloudflare);
        assert!(
            b.iter()
                .all(|s| s.kind == Kind::Mlab || s.download.starts_with("https://"))
        );
        let ids: std::collections::HashSet<_> = b.iter().map(|s| &s.id).collect();
        assert_eq!(ids.len(), b.len());
        assert!(b.iter().any(|s| s.id == "vultr-fra-de"));
        assert_eq!(b.last().unwrap().kind, Kind::Mlab);
        assert!(
            b.iter()
                .filter(|s| s.id.starts_with("vultr-"))
                .all(|s| s.max_streams == 1)
        );
    }

    #[test]
    fn librespeed_list() {
        let body = r#"[
          {"name":"Example A","server":"https://a.example/backend","id":51,"dlURL":"garbage.php","ulURL":"empty.php","pingURL":"empty.php","getIpURL":"getIP.php"},
          {"name":"Example B","server":"//b.example/","id":"b","dlURL":"backend/garbage.php","ulURL":"backend/empty.php"},
          {"name":"Bad","server":"ftp://c.example","id":3,"dlURL":"g","ulURL":"e"},
          {"name":"Missing"}
        ]"#;
        let l = parse_librespeed(body).unwrap();
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].download, "https://a.example/backend/garbage.php");
        assert_eq!(l[0].id, "librespeed-51");
        assert_eq!(l[1].upload, "https://b.example/backend/empty.php");
        assert!(parse_librespeed("[]").is_err());
        assert!(parse_librespeed("<html>").is_err());
    }

    #[test]
    fn locate_reply() {
        let body = r#"{"results":[{"machine":"mlab1-xyz01.example","location":{"city":"Miami","country":"US"},
          "urls":{"ws:///ndt/v7/download":"ws://h/ndt/v7/download?access_token=t",
                  "wss:///ndt/v7/download":"wss://h/ndt/v7/download?access_token=t",
                  "wss:///ndt/v7/upload":"wss://h/ndt/v7/upload?access_token=t"}}]}"#;
        let t = parse_locate(body).unwrap();
        assert_eq!(t.place, "Miami, US");
        assert_eq!(t.download, "wss://h/ndt/v7/download?access_token=t");
        assert!(parse_locate(r#"{"results":[]}"#).is_err());
        assert!(
            parse_locate(r#"{"results":[{"urls":{"ws:///ndt/v7/download":"ws://h"}}]}"#).is_err()
        );
        assert!(parse_locate("nope").is_err());
    }
}
