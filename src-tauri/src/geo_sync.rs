//! GeoIP probe and consistency mapper.
//!
//! Resolves the proxy's real egress IP, timezone, geolocation coordinates, and
//! matching browser locale so the C++ browser engine aligns with the network exit.

use serde_json::{json, Value};

pub fn language_for_country_code(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "US" => "en-US",
        "GB" | "UK" => "en-GB",
        "CA" => "en-CA",
        "AU" => "en-AU",
        "NZ" => "en-NZ",
        "SG" => "en-SG",
        "JP" => "ja-JP",
        "KR" => "ko-KR",
        "DE" | "AT" => "de-DE",
        "CH" => "de-CH",
        "FR" => "fr-FR",
        "ES" => "es-ES",
        "MX" => "es-MX",
        "IT" => "it-IT",
        "NL" => "nl-NL",
        "BR" => "pt-BR",
        "PT" => "pt-PT",
        "RU" => "ru-RU",
        "PL" => "pl-PL",
        "TR" => "tr-TR",
        "VN" => "vi-VN",
        "TH" => "th-TH",
        "ID" => "id-ID",
        "MY" => "ms-MY",
        "PH" => "en-PH",
        "IN" => "en-IN",
        "SE" => "sv-SE",
        "NO" => "nb-NO",
        "DK" => "da-DK",
        "FI" => "fi-FI",
        "BE" => "nl-BE",
        "IE" => "en-IE",
        "CZ" => "cs-CZ",
        "HU" => "hu-HU",
        "RO" => "ro-RO",
        "GR" => "el-GR",
        "UA" => "uk-UA",
        "AR" => "es-AR",
        "CL" => "es-CL",
        "CO" => "es-CO",
        "AE" | "SA" => "ar-AE",
        "IL" => "he-IL",
        "TW" => "zh-TW",
        "HK" => "zh-HK",
        "CN" => "zh-CN",
        _ => "en-US",
    }
}

/// Classify egress ASN/ISP organization into `"datacenter"`, `"residential"`, or `"unknown"`
/// so users get immediate warning before binding datacenter IPs to sensitive accounts.
pub fn classify_ip_type(org: &str) -> &'static str {
    let lower = org.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return "unknown";
    }
    const DATACENTER_KEYWORDS: &[&str] = &[
        "amazon",
        "aws",
        "google cloud",
        "google llc",
        "microsoft corporation",
        "azure",
        "digitalocean",
        "vultr",
        "choopa",
        "linode",
        "akamai connected",
        "hetzner",
        "ovh",
        "alibaba",
        "aliyun",
        "tencent",
        "huawei cloud",
        "oracle cloud",
        "oracle corporation",
        "contabo",
        "leaseweb",
        "cloudflare",
        "datacamp",
        "m247",
        "zenlayer",
        "g-core",
        "scaleway",
        "upcloud",
        "kamatera",
        "racknerd",
        "colocrossing",
        "psychz",
        "hosting",
        "datacenter",
        "data center",
        "server",
        "vps",
        "cloud",
        "cdn",
        "packet",
        "equinix",
        "cogent",
        "quadranet",
        "sharktech",
        "hostwinds",
        "b2 net",
        "packethub",
    ];
    if DATACENTER_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return "datacenter";
    }
    "residential"
}

/// Parse GeoIP JSON from ipwho.is, ipinfo.io, or ip-api.com into a unified structure.
pub fn parse_any_geo_payload(raw_json: &str, checked_at: &str) -> Result<Value, String> {
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("Invalid GeoIP JSON: {e}"))?;

    if parsed.get("status").and_then(Value::as_str) == Some("fail")
        || parsed.get("success").and_then(Value::as_bool) == Some(false)
    {
        let msg = parsed
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("GeoIP lookup failed");
        return Err(msg.to_string());
    }

    let ip = parsed
        .get("ip")
        .or_else(|| parsed.get("query"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if ip.is_empty() {
        return Err("GeoIP response missing egress IP".into());
    }

    // ipinfo.io puts 2-letter code in `country`; ipwho.is uses `country_code`; ip-api uses `countryCode`
    let raw_country = parsed.get("country").and_then(Value::as_str).unwrap_or("");
    let country_code = parsed
        .get("country_code")
        .or_else(|| parsed.get("countryCode"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| if raw_country.len() == 2 { raw_country } else { "US" })
        .to_ascii_uppercase();
    let country = if raw_country.is_empty() {
        country_code.clone()
    } else {
        raw_country.to_string()
    };

    let region = parsed
        .get("regionName")
        .or_else(|| parsed.get("region"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let city = parsed
        .get("city")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let timezone = parsed
        .get("timezone")
        .and_then(|tz| {
            tz.as_str()
                .or_else(|| tz.get("id").and_then(Value::as_str))
        })
        .filter(|s| !s.is_empty())
        .unwrap_or("America/New_York")
        .to_string();

    let (latitude, longitude) = if let (Some(lat), Some(lon)) = (
        parsed
            .get("latitude")
            .or_else(|| parsed.get("lat"))
            .and_then(Value::as_f64),
        parsed
            .get("longitude")
            .or_else(|| parsed.get("lon"))
            .and_then(Value::as_f64),
    ) {
        (Some(lat), Some(lon))
    } else if let Some(loc) = parsed.get("loc").and_then(Value::as_str) {
        let mut parts = loc.split(',');
        let lat = parts.next().and_then(|s| s.trim().parse::<f64>().ok());
        let lon = parts.next().and_then(|s| s.trim().parse::<f64>().ok());
        (lat, lon)
    } else {
        (None, None)
    };

    let org = parsed
        .get("org")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.get("organization").and_then(Value::as_str).filter(|s| !s.is_empty()))
        .or_else(|| parsed.get("isp").and_then(Value::as_str).filter(|s| !s.is_empty()))
        .or_else(|| {
            parsed
                .get("connection")
                .and_then(|c| c.get("isp").or_else(|| c.get("org")))
                .and_then(Value::as_str)
        })
        .unwrap_or("")
        .to_string();

    let language = language_for_country_code(&country_code);
    let ip_type = classify_ip_type(&org);

    Ok(json!({
        "ip": ip,
        "country": country,
        "countryCode": country_code,
        "region": region,
        "city": city,
        "timezone": timezone,
        "language": language,
        "latitude": latitude,
        "longitude": longitude,
        "org": org,
        "ipType": ip_type,
        "checkedAt": checked_at
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_country_code_and_parses_geo_payload() {
        let raw = r#"{"status":"success","query":"198.51.100.7","country":"Japan","countryCode":"JP","regionName":"Tokyo","city":"Tokyo","timezone":"Asia/Tokyo","lat":35.6762,"lon":139.6503,"org":"NTT Communications"}"#;
        let geo = parse_any_geo_payload(raw, "2026-12-10T00:00:00Z").unwrap();
        assert_eq!(geo["ip"], "198.51.100.7");
        assert_eq!(geo["timezone"], "Asia/Tokyo");
        assert_eq!(geo["language"], "ja-JP");
        assert_eq!(geo["latitude"], 35.6762);
        assert_eq!(geo["ipType"], "residential");
        assert_eq!(classify_ip_type("AS14061 DigitalOcean, LLC"), "datacenter");
        assert_eq!(classify_ip_type("Amazon.com, Inc."), "datacenter");
        assert_eq!(classify_ip_type("Comcast Cable Communications"), "residential");
    }
}
