//! CVE lookups in the NIST National Vulnerability Database (API 2.0).

use std::time::Duration;

use serde::Deserialize;
use serde_json::json;
use ureq::http::Uri;

use super::{Fact, Findings, Reference, SourceReport};
use crate::core::analysis::IndicatorKind;

const SOURCE: &str = "NVD";
/// Popular libraries affect hundreds of downstream products, far more than a report can use.
const MAX_PRODUCTS: usize = 5;
/// Some CVEs list every affected release on its own.
const MAX_VERSIONS: usize = 8;
const MAX_REFERENCES: usize = 5;

#[derive(Deserialize)]
struct Response {
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    published: String,
    vuln_status: String,
    descriptions: Vec<Text>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    weaknesses: Vec<Weakness>,
    #[serde(default)]
    configurations: Vec<Configuration>,
    /// Versions reported by the CVE's publisher, present before NVD analyzes the entry.
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    references: Vec<Link>,
}

#[derive(Deserialize)]
struct Text {
    lang: String,
    value: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Metrics {
    #[serde(rename = "cvssMetricV40")]
    v40: Vec<Metric>,
    #[serde(rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(rename = "cvssMetricV30")]
    v30: Vec<Metric>,
    #[serde(rename = "cvssMetricV2")]
    v2: Vec<Metric>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(rename = "type")]
    kind: String,
    cvss_data: CvssData,
    /// CVSS v2 keeps the severity here instead of in `cvss_data`.
    base_severity: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CvssData {
    version: String,
    vector_string: String,
    base_score: f64,
    base_severity: Option<String>,
}

#[derive(Deserialize)]
struct Weakness {
    description: Vec<Text>,
}

#[derive(Deserialize)]
struct Configuration {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Node {
    cpe_match: Vec<CpeMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CpeMatch {
    vulnerable: bool,
    criteria: String,
    version_start_including: Option<String>,
    version_start_excluding: Option<String>,
    version_end_including: Option<String>,
    version_end_excluding: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Affected {
    affected_data: Vec<AffectedProduct>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AffectedProduct {
    product: Option<String>,
    package_name: Option<String>,
    #[serde(default)]
    versions: Vec<AffectedVersion>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AffectedVersion {
    version: String,
    status: String,
    less_than: Option<String>,
    less_than_or_equal: Option<String>,
}

#[derive(Deserialize)]
struct Link {
    url: String,
    #[serde(default)]
    tags: Vec<String>,
}

pub fn lookup(cve: &str) -> SourceReport {
    SourceReport::new(SOURCE, fetch(cve).and_then(|body| parse(&body)))
}

fn fetch(cve: &str) -> Result<String, String> {
    let id = cve.trim().to_ascii_uppercase();
    if IndicatorKind::detect(&id) != IndicatorKind::Cve {
        return Err("NVD lookup supports CVE identifiers only.".into());
    }
    let key = std::env::var("NVD_API_KEY").unwrap_or_default();
    let key = key.trim();

    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .https_only(true)
        .build();
    let mut request = ureq::Agent::new_with_config(config)
        .get("https://services.nvd.nist.gov/rest/json/cves/2.0")
        .query("cveId", &id)
        .header("accept", "application/json");
    if !key.is_empty() {
        request = request.header("apiKey", key);
    }

    match request.call() {
        Ok(mut response) if response.status().is_success() => response
            .body_mut()
            .read_to_string()
            .map_err(|_| "Could not read the NVD response.".into()),
        Ok(response) => Err(status_message(response.status().as_u16(), !key.is_empty())),
        Err(ureq::Error::StatusCode(status)) => Err(status_message(status, !key.is_empty())),
        Err(_) => Err("Could not reach NVD. Check your network and try again.".into()),
    }
}

fn status_message(status: u16, has_key: bool) -> String {
    match status {
        403 | 429 if has_key => "NVD rate limit exceeded. Try again in 30 seconds.".into(),
        403 | 429 => {
            "NVD rate limit exceeded. Try again in 30 seconds or set NVD_API_KEY in .env.".into()
        }
        // NVD reports a bad key as 404. An unknown CVE is a 200 with an empty list.
        404 if has_key => "NVD rejected the request. Check NVD_API_KEY in .env.".into(),
        _ => format!("NVD returned HTTP {status}."),
    }
}

/// Returns `None` when NVD has no entry for the CVE.
fn parse(body: &str) -> Result<Option<Findings>, String> {
    let response: Response =
        serde_json::from_str(body).map_err(|_| "Could not read the NVD response.")?;
    Ok(response
        .vulnerabilities
        .into_iter()
        .next()
        .map(|entry| findings(entry.cve)))
}

fn findings(cve: Cve) -> Findings {
    let mut facts = Vec::new();
    let mut gaps = Vec::new();

    let description = english(&cve.descriptions).next().unwrap_or_default();
    if !description.is_empty() {
        facts.push(Fact::Description {
            text: description.into(),
        });
    }

    let rejected = cve.vuln_status == "Rejected";
    if rejected {
        gaps.push("This CVE was rejected and is not a recognized vulnerability.".into());
    }

    if let Some(metric) = best_metric(&cve.metrics) {
        let data = &metric.cvss_data;
        facts.push(Fact::Cvss {
            version: data.version.clone(),
            score: data.base_score,
            severity: data
                .base_severity
                .as_ref()
                .or(metric.base_severity.as_ref())
                .map_or_else(
                    || "unknown".into(),
                    |severity| severity.to_ascii_lowercase(),
                ),
            vector: data.vector_string.clone(),
        });
    } else if !rejected {
        gaps.push("NVD has no CVSS score for this CVE.".into());
    }

    let mut products = analyzed_products(&cve.configurations);
    if products.is_empty() {
        products = reported_products(&cve.affected);
        if !products.is_empty() {
            gaps.push(
                "NVD has not analyzed the affected versions. They come from the CVE's publisher."
                    .into(),
            );
        } else if !rejected {
            gaps.push("NVD does not list affected versions for this CVE.".into());
        }
    }
    // The vulnerable project is named in the description, unlike the products that bundle it.
    let text = description.to_ascii_lowercase();
    products.sort_by_key(|(product, _)| {
        let name = product.rsplit('/').next().unwrap_or(product);
        !text.contains(&name.to_ascii_lowercase())
    });
    if products.len() > MAX_PRODUCTS {
        gaps.push(format!(
            "NVD lists {} affected products. Only {MAX_PRODUCTS} are shown.",
            products.len()
        ));
        products.truncate(MAX_PRODUCTS);
    }
    let mut shortened = false;
    for (_, versions) in &mut products {
        if versions.len() > MAX_VERSIONS {
            // Ranges say more than single releases.
            versions.sort_by_key(|version| !version.contains(['<', '>']));
            versions.truncate(MAX_VERSIONS);
            shortened = true;
        }
    }
    if shortened {
        gaps.push(format!(
            "Only {MAX_VERSIONS} affected version entries per product are shown. NVD lists more."
        ));
    }
    facts.extend(
        products
            .into_iter()
            .map(|(product, versions)| Fact::AffectedVersions { product, versions }),
    );

    let mut weaknesses: Vec<&str> = cve
        .weaknesses
        .iter()
        .flat_map(|weakness| english(&weakness.description))
        .collect();
    weaknesses.sort_unstable();
    weaknesses.dedup();

    let mut references = vec![Reference {
        name: SOURCE.into(),
        url: format!("https://nvd.nist.gov/vuln/detail/{}", cve.id),
    }];
    for tag in ["Patch", "Vendor Advisory"] {
        for link in cve
            .references
            .iter()
            .filter(|link| link.tags.iter().any(|t| t == tag))
        {
            let Some(host) = web_host(&link.url) else {
                continue;
            };
            let name = format!("{tag} · {host}");
            // One link per label, so that every source chip in the HUD is different.
            if references.len() < MAX_REFERENCES
                && references
                    .iter()
                    .all(|reference| reference.url != link.url && reference.name != name)
            {
                references.push(Reference {
                    name,
                    url: link.url.clone(),
                });
            }
        }
    }

    let context = json!({
        "id": cve.id,
        "status": cve.vuln_status,
        "published": cve.published,
        "weaknesses": weaknesses,
        "facts": facts,
    });
    Findings {
        facts,
        context,
        references,
        gaps,
    }
}

/// Returns the host of a web link, or `None` for links that must not reach the OS handler.
fn web_host(url: &str) -> Option<String> {
    let uri: Uri = url.parse().ok()?;
    if !matches!(uri.scheme_str(), Some("https" | "http")) {
        return None;
    }
    let host = uri.host()?.to_ascii_lowercase();
    Some(host.strip_prefix("www.").unwrap_or(&host).into())
}

fn english(texts: &[Text]) -> impl Iterator<Item = &str> {
    texts
        .iter()
        .filter(|text| text.lang == "en")
        .map(|text| text.value.as_str())
}

/// Newest CVSS version first, NVD's own score before the publisher's.
fn best_metric(metrics: &Metrics) -> Option<&Metric> {
    [&metrics.v40, &metrics.v31, &metrics.v30, &metrics.v2]
        .into_iter()
        .find(|list| !list.is_empty())
        .and_then(|list| {
            list.iter()
                .find(|metric| metric.kind == "Primary")
                .or(list.first())
        })
}

type Product = (String, Vec<String>);

fn add_version(products: &mut Vec<Product>, product: String, version: String) {
    match products.iter_mut().find(|(name, _)| *name == product) {
        Some((_, versions)) if versions.contains(&version) => {}
        Some((_, versions)) => versions.push(version),
        None => products.push((product, vec![version])),
    }
}

fn analyzed_products(configurations: &[Configuration]) -> Vec<Product> {
    let mut products = Vec::new();
    let matches = configurations
        .iter()
        .flat_map(|configuration| &configuration.nodes)
        .flat_map(|node| &node.cpe_match)
        .filter(|cpe| cpe.vulnerable);
    for cpe in matches {
        // cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:...
        let fields = split_cpe(&cpe.criteria);
        let [_, _, _, vendor, product, version, update, ..] = fields.as_slice() else {
            continue;
        };
        let bounds: Vec<String> = [
            (">=", &cpe.version_start_including),
            (">", &cpe.version_start_excluding),
            ("<=", &cpe.version_end_including),
            ("<", &cpe.version_end_excluding),
        ]
        .into_iter()
        .filter_map(|(operator, bound)| bound.as_ref().map(|bound| format!("{operator} {bound}")))
        .collect();
        let versions = if !bounds.is_empty() {
            bounds.join(", ")
        } else if version == "*" {
            "all versions".into()
        } else if version == "-" {
            "version not specified".into()
        } else if update == "*" || update == "-" {
            version.clone()
        } else {
            format!("{version} {update}")
        };
        let name = if vendor == product {
            product.clone()
        } else {
            format!("{vendor}/{product}")
        };
        add_version(&mut products, name.replace('_', " "), versions);
    }
    products
}

/// Splits a CPE name on unescaped colons and drops the escaping backslashes.
fn split_cpe(criteria: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut chars = criteria.chars();
    while let Some(c) = chars.next() {
        match c {
            ':' => fields.push(String::new()),
            '\\' => fields.last_mut().unwrap().extend(chars.next()),
            _ => fields.last_mut().unwrap().push(c),
        }
    }
    fields
}

fn reported_products(affected: &[Affected]) -> Vec<Product> {
    let mut products = Vec::new();
    for entry in affected.iter().flat_map(|affected| &affected.affected_data) {
        let Some(name) = entry.product.as_ref().or(entry.package_name.as_ref()) else {
            continue;
        };
        for version in entry.versions.iter().filter(|v| v.status == "affected") {
            let end = match (&version.less_than, &version.less_than_or_equal) {
                (Some(end), _) => Some(format!("< {end}")),
                (None, Some(end)) => Some(format!("<= {end}")),
                (None, None) => None,
            };
            let start = version.version.as_str();
            let versions = match end {
                Some(end) if matches!(start, "0" | "*") => end,
                Some(end) => format!(">= {start}, {end}"),
                None => start.into(),
            };
            add_version(&mut products, name.clone(), versions);
        }
    }
    products
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::Outcome;

    macro_rules! fixture {
        ($cve:literal) => {
            parse(include_str!(concat!(
                "../../tests/fixtures/nvd/",
                $cve,
                ".json"
            )))
            .unwrap()
        };
    }

    fn affected(findings: &Findings) -> Vec<(&str, Vec<&str>)> {
        findings
            .facts
            .iter()
            .filter_map(|fact| match fact {
                Fact::AffectedVersions { product, versions } => Some((
                    product.as_str(),
                    versions.iter().map(String::as_str).collect(),
                )),
                _ => None,
            })
            .collect()
    }

    fn cvss(findings: &Findings) -> Option<(&str, f64, &str)> {
        findings.facts.iter().find_map(|fact| match fact {
            Fact::Cvss {
                version,
                score,
                severity,
                ..
            } => Some((version.as_str(), *score, severity.as_str())),
            _ => None,
        })
    }

    #[test]
    fn puts_the_vulnerable_project_before_products_that_bundle_it() {
        let findings = fixture!("CVE-2021-44228").unwrap();
        assert_eq!(cvss(&findings), Some(("3.1", 10.0, "critical")));

        let products = affected(&findings);
        assert_eq!(products.len(), MAX_PRODUCTS);
        assert_eq!(products[0].0, "apache/log4j");
        assert!(products[0].1.contains(&">= 2.13.0, < 2.15.0"));
        assert!(products[0].1.contains(&"2.0 beta9"));
        assert!(findings.gaps[0].contains("affected products"));
        assert_eq!(
            findings.references[0].url,
            "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
        );
        let mut names: Vec<&str> = findings
            .references
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert!(names.len() > 1 && names.len() <= MAX_REFERENCES);
        names.sort_unstable();
        assert!(names.windows(2).all(|pair| pair[0] != pair[1]));
        // The raw response is about 87 KB, too much for a local model.
        assert!(findings.context.to_string().len() < 6_000);
    }

    #[test]
    fn reads_npm_library_versions() {
        let findings = fixture!("CVE-2020-8203").unwrap();
        assert_eq!(cvss(&findings), Some(("3.1", 7.4, "high")));
        assert_eq!(affected(&findings)[0], ("lodash", vec!["< 4.17.20"]));
    }

    #[test]
    fn uses_publisher_versions_until_nvd_analyzes_the_cve() {
        let findings = fixture!("CVE-2026-103759").unwrap();
        assert_eq!(
            affected(&findings),
            [("FreeRDP", vec![">= 3.32.0, < 3.34.0"])]
        );
        assert!(findings.gaps[0].contains("publisher"));
    }

    #[test]
    fn flags_rejected_and_unknown_cves() {
        let rejected = fixture!("CVE-2023-4881").unwrap();
        assert_eq!(cvss(&rejected), None);
        assert_eq!(rejected.gaps.len(), 1);
        assert!(rejected.gaps[0].contains("rejected"));

        assert_eq!(fixture!("CVE-2099-99999"), None);
        assert!(parse("<html>").is_err());
    }

    #[test]
    fn reports_failures_without_calling_them_missing() {
        assert!(matches!(
            lookup("lodash@4.17.20").outcome,
            Outcome::Failed(_)
        ));
        assert!(status_message(429, false).contains("NVD_API_KEY"));
        assert!(!status_message(429, true).contains("NVD_API_KEY"));
        assert!(status_message(404, true).contains("NVD_API_KEY"));
        assert_eq!(status_message(503, false), "NVD returned HTTP 503.");
    }

    #[test]
    fn keeps_only_web_links_and_labels_them_with_the_host() {
        assert_eq!(
            web_host("https://www.GitHub.com/a/b?c=d#e").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            web_host("https://github.com@evil.example/").as_deref(),
            Some("evil.example")
        );
        for url in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ms-msdt:/id",
            "github.com",
            "",
        ] {
            assert_eq!(web_host(url), None, "{url}");
        }

        let mut body: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/nvd/CVE-2020-8203.json"))
                .unwrap();
        body["vulnerabilities"][0]["cve"]["references"] = json!([
            { "url": "file:///Applications/Calculator.app", "tags": ["Patch"] },
            { "url": "https://github.com/lodash/lodash/pull/1", "tags": ["Patch"] },
            { "url": "https://github.com/lodash/lodash/pull/2", "tags": ["Patch"] },
            { "url": "https://www.oracle.com/alert.html", "tags": ["Vendor Advisory"] },
        ]);
        let findings = parse(&body.to_string()).unwrap().unwrap();
        let names: Vec<&str> = findings
            .references
            .iter()
            .map(|r| r.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["NVD", "Patch · github.com", "Vendor Advisory · oracle.com"]
        );
    }

    #[test]
    fn limits_versions_and_keeps_ranges_first() {
        let mut matches: Vec<_> = (0..30)
            .map(|n| {
                json!({ "vulnerable": true, "criteria": format!("cpe:2.3:a:acme:mail_server:1.{n}:*:*:*:*:*:*:*") })
            })
            .collect();
        matches.push(json!({
            "vulnerable": true,
            "criteria": "cpe:2.3:a:acme:mail_server:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "3.0",
        }));
        let mut body: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/nvd/CVE-2020-8203.json"))
                .unwrap();
        body["vulnerabilities"][0]["cve"]["configurations"] =
            json!([{ "nodes": [{ "cpeMatch": matches }] }]);
        let findings = parse(&body.to_string()).unwrap().unwrap();

        let products = affected(&findings);
        assert_eq!(products[0].0, "acme/mail server");
        assert_eq!(products[0].1.len(), MAX_VERSIONS);
        assert_eq!(products[0].1[0], "< 3.0");
        assert!(findings.gaps[0].contains("NVD lists more"));
    }

    #[test]
    fn splits_escaped_cpe_names() {
        assert_eq!(
            split_cpe(r"cpe:2.3:a:cisco:dna_spaces\:_connector:1.0"),
            ["cpe", "2.3", "a", "cisco", "dna_spaces:_connector", "1.0"]
        );
    }

    #[test]
    fn report_survives_a_cache_round_trip() {
        let report = SourceReport {
            source: SOURCE.into(),
            fetched_at: 1,
            outcome: Outcome::Found(fixture!("CVE-2020-8203").unwrap()),
        };
        let stored = serde_json::to_string(&report).unwrap();
        assert_eq!(
            serde_json::from_str::<SourceReport>(&stored).unwrap(),
            report
        );
    }
}
