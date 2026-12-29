//! Known vulnerabilities of npm and PyPI packages from OSV.dev.

use std::cmp::Ordering;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use super::{Fact, Findings, Reference, SourceReport};
use crate::core::analysis::{IndicatorKind, PackageRef, parse_package};

const SOURCE: &str = "OSV.dev";
/// Old versions of popular packages have dozens of advisories.
const MAX_ADVISORIES: usize = 10;
const MAX_REFERENCES: usize = 5;
const MAX_UPGRADE_CHECKS: usize = 3;
const MAX_PAGES: usize = 10;
const MAX_UNFIXED_NAMES: usize = 3;
const MAX_SUMMARY_CHARS: usize = 200;

#[derive(Default, Deserialize)]
struct Response {
    #[serde(default)]
    vulns: Vec<Vulnerability>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Vulnerability {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    summary: Option<String>,
    details: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Package>,
    #[serde(default)]
    ranges: Vec<Range>,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    events: Vec<Event>,
}

#[derive(Deserialize)]
struct Event {
    fixed: Option<String>,
}

/// One vulnerability, merged from every database that describes it.
struct Advisory {
    ids: Vec<String>,
    summary: String,
    severity: String,
    fixed_in: Option<String>,
}

impl Advisory {
    fn cves(&self) -> Vec<String> {
        let is_cve = |id: &&String| IndicatorKind::detect(id) == IndicatorKind::Cve;
        self.ids.iter().filter(is_cve).cloned().collect()
    }
}

/// Returns the report and every CVE found, including those the report leaves out.
///
/// OSV.dev answers the same way for unknown packages and for packages without known
/// vulnerabilities, so `NotFound` covers both.
pub fn lookup(package: &str) -> (SourceReport, Vec<String>) {
    // One client for the whole lookup, so that upgrade checks reuse the connection.
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .https_only(true)
        .build();
    let client = ureq::Agent::new_with_config(config);
    let result = parse_package(package.trim())
        .ok_or_else(|| "OSV.dev lookup supports npm and PyPI packages with a version.".into())
        .and_then(|package| investigate(&package, |package| query(&client, package)));
    let (result, cves) = match result {
        Ok(Some((findings, cves))) => (Ok(Some(findings)), cves),
        Ok(None) => (Ok(None), vec![]),
        Err(message) => (Err(message), vec![]),
    };
    (SourceReport::new(SOURCE, result), cves)
}

fn query(client: &ureq::Agent, package: &PackageRef) -> Result<Vec<Vulnerability>, String> {
    let mut vulnerabilities = Vec::new();
    let mut page_token = String::new();
    for _ in 0..MAX_PAGES {
        let request = json!({
            "version": package.version,
            "package": { "name": package.name, "ecosystem": package.ecosystem },
            "page_token": page_token,
        });
        let page: Response = match client
            .post("https://api.osv.dev/v1/query")
            .send_json(request)
        {
            Ok(mut response) if response.status().is_success() => {
                response
                    .body_mut()
                    .read_json()
                    .map_err(|_| "Could not read the OSV.dev response.")?
            }
            Ok(response) => return Err(format!("OSV.dev returned HTTP {}.", response.status())),
            Err(ureq::Error::StatusCode(status)) => {
                return Err(format!("OSV.dev returned HTTP {status}."));
            }
            Err(_) => {
                return Err("Could not reach OSV.dev. Check your network and try again.".into());
            }
        };
        vulnerabilities.extend(page.vulns);
        match page.next_page_token {
            Some(token) if !token.is_empty() => page_token = token,
            _ => return Ok(vulnerabilities),
        }
    }
    Err("OSV.dev returned too many results.".into())
}

fn investigate(
    package: &PackageRef,
    query: impl Fn(&PackageRef) -> Result<Vec<Vulnerability>, String>,
) -> Result<Option<(Findings, Vec<String>)>, String> {
    let mut advisories = advisories(package, query(package)?);
    if advisories.is_empty() {
        return Ok(None);
    }
    advisories.sort_by_key(|advisory| severity_rank(&advisory.severity));

    let mut cves: Vec<String> = advisories.iter().flat_map(Advisory::cves).collect();
    cves.sort_unstable();
    cves.dedup();

    let mut facts = Vec::new();
    let mut gaps = Vec::new();
    match safe_version(package, &advisories, query) {
        Ok(version) => facts.push(Fact::FixedIn {
            package: package.name.clone(),
            version,
        }),
        Err(gap) => gaps.push(gap),
    }

    let total = advisories.len();
    let without_cve = advisories.iter().filter(|a| a.cves().is_empty()).count();
    if total > MAX_ADVISORIES {
        gaps.push(format!(
            "OSV.dev lists {total} vulnerabilities. Only the {MAX_ADVISORIES} most severe are shown."
        ));
        advisories.truncate(MAX_ADVISORIES);
    }
    if without_cve > 0 {
        gaps.push(format!(
            "{without_cve} of {total} vulnerabilities have no CVE, so CISA KEV cannot confirm whether they are exploited."
        ));
    }
    let references = advisories
        .iter()
        .take(MAX_REFERENCES)
        .map(|advisory| Reference {
            name: advisory.ids[0].clone(),
            url: format!("https://osv.dev/vulnerability/{}", advisory.ids[0]),
        })
        .collect();
    facts.extend(advisories.into_iter().map(|advisory| Fact::Advisory {
        cves: advisory.cves(),
        id: advisory.ids.into_iter().next().unwrap_or_default(),
        summary: advisory.summary,
        severity: advisory.severity,
        fixed_in: advisory.fixed_in,
    }));

    let context = json!({
        "package": package.name,
        "ecosystem": package.ecosystem,
        "version": package.version,
        "vulnerability_count": total,
        "facts": facts,
    });
    let findings = Findings {
        facts,
        context,
        references,
        gaps,
    };
    Ok(Some((findings, cves)))
}

/// Merges entries that describe the same vulnerability, such as GHSA and PYSEC ones.
fn advisories(package: &PackageRef, mut vulnerabilities: Vec<Vulnerability>) -> Vec<Advisory> {
    // GitHub entries come first because only they carry a severity label.
    vulnerabilities.sort_by_key(|vulnerability| !vulnerability.id.starts_with("GHSA-"));
    let mut advisories: Vec<Advisory> = Vec::new();
    for vulnerability in vulnerabilities {
        if vulnerability.withdrawn.is_some() {
            continue;
        }
        let fixed_in = fixed_version(package, &vulnerability);
        let severity = severity(&vulnerability);
        let summary = summary(&vulnerability);
        let mut ids = vec![vulnerability.id];
        ids.extend(vulnerability.aliases);
        let known = advisories
            .iter_mut()
            .find(|advisory| ids.iter().any(|id| advisory.ids.contains(id)));
        if let Some(known) = known {
            ids.retain(|id| !known.ids.contains(id));
            known.ids.extend(ids);
            known.fixed_in = known.fixed_in.take().or(fixed_in);
            if known.severity == "unknown" {
                known.severity = severity;
            }
            if known.summary.is_empty() {
                known.summary = summary;
            }
        } else {
            advisories.push(Advisory {
                ids,
                summary,
                severity,
                fixed_in,
            });
        }
    }
    advisories
}

fn summary(vulnerability: &Vulnerability) -> String {
    // Details are Markdown and often open with a heading such as "### Impact".
    let line = [&vulnerability.summary, &vulnerability.details]
        .into_iter()
        .flatten()
        .flat_map(|text| text.lines())
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .unwrap_or_default();
    shorten(line, MAX_SUMMARY_CHARS)
}

/// Cuts long text after a whole word and marks the cut with an ellipsis.
fn shorten(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.into();
    }
    let cut: String = text.chars().take(max_chars).collect();
    let end = cut.rfind(char::is_whitespace).unwrap_or(cut.len());
    let cut = cut[..end].trim_end_matches(|c: char| c.is_whitespace() || ",;:.".contains(c));
    format!("{cut}…")
}

fn severity(vulnerability: &Vulnerability) -> String {
    // Entries of the malicious packages database have no severity of their own.
    if vulnerability.id.starts_with("MAL-") {
        return "critical".into();
    }
    match vulnerability.database_specific["severity"].as_str() {
        Some("CRITICAL") => "critical",
        Some("HIGH") => "high",
        Some("MODERATE" | "MEDIUM") => "medium",
        Some("LOW") => "low",
        _ => "unknown",
    }
    .into()
}

fn severity_rank(severity: &str) -> usize {
    ["critical", "high", "unknown", "medium", "low"]
        .iter()
        .position(|level| *level == severity)
        .unwrap_or(2)
}

/// The nearest release after the checked version that fixes the vulnerability.
fn fixed_version(package: &PackageRef, vulnerability: &Vulnerability) -> Option<String> {
    let normalize = |name: &str| name.to_ascii_lowercase().replace(['_', '.'], "-");
    vulnerability
        .affected
        .iter()
        .filter(|affected| {
            affected.package.as_ref().is_some_and(|candidate| {
                candidate.ecosystem == package.ecosystem
                    && normalize(&candidate.name) == normalize(&package.name)
            })
        })
        .flat_map(|affected| &affected.ranges)
        // Git ranges list commits instead of versions.
        .filter(|range| range.kind != "GIT")
        .flat_map(|range| &range.events)
        .filter_map(|event| event.fixed.as_ref())
        .filter(|fixed| compare_versions(fixed, &package.version).is_gt())
        .min_by(|a, b| compare_versions(a, b))
        .cloned()
}

/// Finds an upgrade and asks OSV.dev about it too, because it can have vulnerabilities of its own.
fn safe_version(
    package: &PackageRef,
    found: &[Advisory],
    query: impl Fn(&PackageRef) -> Result<Vec<Vulnerability>, String>,
) -> Result<String, String> {
    let mut upgrade = package.clone();
    upgrade.version = upgrade_version(found)?;
    for _ in 0..MAX_UPGRADE_CHECKS {
        let vulnerabilities = query(&upgrade).map_err(|_| {
            format!(
                "Could not confirm that {} has no known vulnerabilities.",
                upgrade.version
            )
        })?;
        let remaining = advisories(&upgrade, vulnerabilities);
        if remaining.is_empty() {
            return Ok(upgrade.version);
        }
        upgrade.version = upgrade_version(&remaining)?;
    }
    Err("No version without known vulnerabilities was found.".into())
}

/// The lowest version that includes the fix for every advisory.
///
/// When some have no fix, the error names them and the version that fixes the rest.
fn upgrade_version(advisories: &[Advisory]) -> Result<String, String> {
    let highest = advisories
        .iter()
        .filter_map(|advisory| advisory.fixed_in.as_ref())
        .max_by(|a, b| compare_versions(a, b));
    let unfixed: Vec<&Advisory> = advisories
        .iter()
        .filter(|advisory| advisory.fixed_in.is_none())
        .collect();
    if unfixed.is_empty() {
        return highest
            .cloned()
            .ok_or_else(|| "OSV.dev lists no fixed version.".into());
    }

    let names: Vec<&str> = unfixed
        .iter()
        .take(MAX_UNFIXED_NAMES)
        .map(|advisory| advisory.ids[0].as_str())
        .collect();
    let mut message = format!("OSV.dev lists no fixed version for {}", names.join(", "));
    if unfixed.len() > names.len() {
        message += &format!(" and {} more", unfixed.len() - names.len());
    }
    message.push('.');
    // No version of a malicious package is worth recommending.
    let malicious = unfixed
        .iter()
        .any(|advisory| advisory.ids.iter().any(|id| id.starts_with("MAL-")));
    if let Some(version) = highest.filter(|_| !malicious) {
        message += &format!(" Upgrading to {version} fixes the other known vulnerabilities.");
    }
    Err(message)
}

/// Orders npm and PyPI versions by release number, with pre-releases before the release.
fn compare_versions(a: &str, b: &str) -> Ordering {
    fn split(version: &str) -> (Vec<u64>, bool, &str) {
        let version = version.split('+').next().unwrap_or_default();
        let end = version
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(version.len());
        let (release, suffix) = version.split_at(end);
        let mut numbers: Vec<u64> = release.split('.').filter_map(|n| n.parse().ok()).collect();
        while numbers.last() == Some(&0) {
            numbers.pop();
        }
        (
            numbers,
            suffix.is_empty() || suffix.contains("post"),
            suffix,
        )
    }
    split(a).cmp(&split(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::Outcome;

    macro_rules! fixture {
        ($name:literal) => {
            include_str!(concat!("../../tests/fixtures/osv/", $name, ".json"))
        };
    }

    /// Runs a lookup against saved responses. Versions that are not listed fail.
    fn offline(package: &str, responses: &[(&str, &str)]) -> Option<(Findings, Vec<String>)> {
        investigate(&parse_package(package).unwrap(), |package| {
            let (_, body) = responses
                .iter()
                .find(|(version, _)| *version == package.version)
                .ok_or("offline")?;
            Ok(serde_json::from_str::<Response>(body).unwrap().vulns)
        })
        .unwrap()
    }

    fn upgrade(findings: &Findings) -> Option<&str> {
        findings.facts.iter().find_map(|fact| match fact {
            Fact::FixedIn { version, .. } => Some(version.as_str()),
            _ => None,
        })
    }

    fn advisory_ids(findings: &Findings) -> Vec<&str> {
        findings
            .facts
            .iter()
            .filter_map(|fact| match fact {
                Fact::Advisory { id, .. } => Some(id.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn recommends_the_version_that_fixes_every_npm_advisory() {
        let responses = [("4.17.20", fixture!("lodash-4.17.20")), ("4.18.0", "{}")];
        let (findings, cves) = offline("lodash@4.17.20", &responses).unwrap();

        assert_eq!(upgrade(&findings), Some("4.18.0"));
        assert_eq!(
            cves,
            [
                "CVE-2020-28500",
                "CVE-2021-23337",
                "CVE-2025-13465",
                "CVE-2026-4800"
            ]
        );
        assert!(matches!(
            &findings.facts[1],
            Fact::Advisory { severity, fixed_in: Some(_), .. } if severity == "high"
        ));
        assert!(findings.gaps.is_empty());
    }

    #[test]
    fn merges_pypi_advisories_from_two_databases() {
        let responses = [("2.19.0", fixture!("requests-2.19.0")), ("2.33.0", "{}")];
        let (findings, cves) = offline("requests==2.19.0", &responses).unwrap();

        assert_eq!(upgrade(&findings), Some("2.33.0"));
        let ids = advisory_ids(&findings);
        assert_eq!((ids.len(), cves.len()), (5, 5));
        assert!(ids.iter().all(|id| id.starts_with("GHSA-")));
    }

    #[test]
    fn keeps_looking_when_the_upgrade_is_vulnerable_too() {
        let vulnerable = |id: &str, fixed: &str| {
            json!({ "vulns": [{ "id": id, "affected": [{
                "package": { "name": "demo", "ecosystem": "npm" },
                "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": fixed }] }]
            }] }] })
            .to_string()
        };
        let (first, second) = (vulnerable("GHSA-1", "1.1.0"), vulnerable("GHSA-2", "1.2.0"));
        let responses = [
            ("1.0.0", first.as_str()),
            ("1.1.0", &second),
            ("1.2.0", "{}"),
        ];
        let (findings, _) = offline("demo@1.0.0", &responses).unwrap();
        assert_eq!(upgrade(&findings), Some("1.2.0"));

        let (findings, _) = offline("demo@1.0.0", &responses[..1]).unwrap();
        assert_eq!(upgrade(&findings), None);
        assert!(findings.gaps[0].contains("Could not confirm"));
    }

    #[test]
    fn reports_malicious_packages_without_a_fix() {
        let body = r#"{"vulns":[{"id":"MAL-2025-1","summary":"Malicious code in demo (npm)"}]}"#;
        let (findings, cves) = offline("demo@1.0.0", &[("1.0.0", body)]).unwrap();
        assert!(cves.is_empty());
        assert!(matches!(
            &findings.facts[0],
            Fact::Advisory { severity, fixed_in: None, .. } if severity == "critical"
        ));
        assert!(findings.gaps[0].contains("no fixed version"));
        assert!(findings.gaps[1].contains("no CVE"));

        let responses = [("3.3.6", fixture!("event-stream-3.3.6")), ("4.0.0", "{}")];
        let (findings, _) = offline("event-stream@3.3.6", &responses).unwrap();
        assert_eq!(upgrade(&findings), Some("4.0.0"));
    }

    #[test]
    fn suggests_a_partial_upgrade_when_one_advisory_has_no_fix() {
        let advisory = |id: &str, fixed_in: Option<&str>| Advisory {
            ids: vec![id.into()],
            summary: String::new(),
            severity: "high".into(),
            fixed_in: fixed_in.map(Into::into),
        };
        let mut found = vec![
            advisory("GHSA-1", Some("1.9.0")),
            advisory("GHSA-2", None),
            advisory("GHSA-3", Some("1.10.0")),
        ];
        assert_eq!(
            upgrade_version(&found).unwrap_err(),
            "OSV.dev lists no fixed version for GHSA-2. Upgrading to 1.10.0 fixes the other known vulnerabilities."
        );
        found.push(advisory("MAL-1", None));
        assert_eq!(
            upgrade_version(&found).unwrap_err(),
            "OSV.dev lists no fixed version for GHSA-2, MAL-1."
        );
    }

    #[test]
    fn ignores_malformed_cve_aliases() {
        let body = r#"{"vulns":[{"id":"GHSA-1","aliases":["CVE-2021-23337","CVE-PENDING"]}]}"#;
        let (_, cves) = offline("demo@1.0.0", &[("1.0.0", body)]).unwrap();
        assert_eq!(cves, ["CVE-2021-23337"]);
    }

    #[test]
    fn fills_missing_details_from_the_merged_advisory() {
        let body = r##"{"vulns":[
            {"id":"GHSA-1","aliases":["MAL-1"],"summary":""},
            {"id":"MAL-1","summary":" ","details":"\n### Impact\nSteals tokens."}
        ]}"##;
        let (findings, _) = offline("demo@1.0.0", &[("1.0.0", body)]).unwrap();
        assert_eq!(advisory_ids(&findings), ["GHSA-1"]);
        assert!(matches!(
            &findings.facts[0],
            Fact::Advisory { severity, summary, .. }
                if severity == "critical" && summary == "Steals tokens."
        ));
    }

    #[test]
    fn shortens_text_after_a_whole_word() {
        assert_eq!(shorten("short text", 10), "short text");
        assert_eq!(
            shorten("prototype pollution, in lodash", 22),
            "prototype pollution…"
        );
        assert_eq!(shorten("żółćżółć", 4), "żółć…");
    }

    #[test]
    fn separates_missing_packages_from_failures() {
        assert!(offline("lodash@99.0.0", &[("99.0.0", "{}")]).is_none());
        let package = parse_package("lodash@4.17.20").unwrap();
        assert!(investigate(&package, |_| Err("down".into())).is_err());
        assert!(matches!(lookup("8.8.8.8").0.outcome, Outcome::Failed(_)));
    }

    #[test]
    fn orders_versions() {
        for (lower, higher) in [
            ("4.9.0", "4.17.0"),
            ("3.2a1", "3.2"),
            ("1.0.0-beta.1", "1.0.0"),
            ("1.0", "1.0.post1"),
        ] {
            assert_eq!(
                compare_versions(lower, higher),
                Ordering::Less,
                "{lower} {higher}"
            );
        }
        assert_eq!(compare_versions("2.0", "2.0.0"), Ordering::Equal);
    }
}
