//! Active exploitation status from the CISA Known Exploited Vulnerabilities catalog.

use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use super::{Fact, Findings, Reference, SourceReport};
use crate::core::analysis::IndicatorKind;

const SOURCE: &str = "CISA KEV";
/// CISA publishes the whole catalog (about 2 MB) and has no lookup for a single CVE.
const CATALOG_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

#[derive(Deserialize)]
struct Catalog {
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "cveID")]
    cve_id: String,
    vulnerability_name: String,
    date_added: String,
    required_action: String,
    due_date: String,
    known_ransomware_campaign_use: String,
}

/// Checks all CVEs with one download of the catalog.
///
/// `NotFound` means CISA has not confirmed exploitation, not that there is none.
pub fn lookup(cves: &[&str]) -> SourceReport {
    SourceReport::new(SOURCE, find(cves))
}

fn find(cves: &[&str]) -> Result<Option<Findings>, String> {
    let cves: Vec<&str> = cves.iter().map(|cve| cve.trim()).collect();
    let is_cve = |cve: &&str| IndicatorKind::detect(cve) == IndicatorKind::Cve;
    if cves.is_empty() || !cves.iter().all(is_cve) {
        return Err("CISA KEV lookup supports CVE identifiers only.".into());
    }
    parse(&fetch()?, &cves)
}

fn fetch() -> Result<String, String> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .https_only(true)
        .build();
    match ureq::Agent::new_with_config(config).get(CATALOG_URL).call() {
        Ok(mut response) if response.status().is_success() => response
            .body_mut()
            .read_to_string()
            .map_err(|_| "Could not read the CISA KEV catalog.".into()),
        Ok(response) => Err(format!("CISA KEV returned HTTP {}.", response.status())),
        Err(ureq::Error::StatusCode(status)) => Err(format!("CISA KEV returned HTTP {status}.")),
        Err(_) => Err("Could not reach CISA KEV. Check your network and try again.".into()),
    }
}

fn parse(body: &str, cves: &[&str]) -> Result<Option<Findings>, String> {
    let catalog: Catalog =
        serde_json::from_str(body).map_err(|_| "Could not read the CISA KEV catalog.")?;
    // An empty catalog is a broken download, not proof that a CVE is unlisted.
    if catalog.vulnerabilities.is_empty() {
        return Err("The CISA KEV catalog is empty.".into());
    }
    let listed: Vec<Entry> = catalog
        .vulnerabilities
        .into_iter()
        .filter(|entry| {
            cves.iter()
                .any(|cve| entry.cve_id.eq_ignore_ascii_case(cve))
        })
        .collect();
    Ok((!listed.is_empty()).then(|| findings(listed)))
}

fn findings(entries: Vec<Entry>) -> Findings {
    let context = entries
        .iter()
        .map(|entry| {
            json!({
                "id": entry.cve_id,
                "name": entry.vulnerability_name,
                "actively_exploited_since": entry.date_added,
                "required_action": entry.required_action,
                "federal_due_date": entry.due_date,
                "used_in_ransomware_campaigns": entry.known_ransomware_campaign_use,
            })
        })
        .collect();
    let references = entries
        .iter()
        .map(|entry| Reference {
            name: SOURCE.into(),
            url: format!(
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={}",
                entry.cve_id
            ),
        })
        .collect();
    let facts = entries
        .into_iter()
        .map(|entry| Fact::ActivelyExploited {
            cve: entry.cve_id,
            since: entry.date_added,
            required_action: entry.required_action,
        })
        .collect();
    Findings {
        facts,
        context,
        references,
        gaps: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intelligence::Outcome;

    const CATALOG: &str = include_str!("../../tests/fixtures/kev/catalog.json");

    #[test]
    fn finds_exploited_cve_in_any_letter_case() {
        let findings = parse(CATALOG, &["CVE-2020-8203", "cve-2021-44228"])
            .unwrap()
            .unwrap();
        assert!(matches!(
            &findings.facts[0],
            Fact::ActivelyExploited { cve, since, required_action }
                if cve == "CVE-2021-44228" && since == "2021-12-10" && !required_action.is_empty()
        ));
        assert_eq!(findings.context[0]["used_in_ransomware_campaigns"], "Known");
        assert_eq!(findings.facts.len(), 1);
        assert!(findings.references[0].url.ends_with("CVE-2021-44228"));
    }

    #[test]
    fn separates_unlisted_cves_from_failures() {
        assert_eq!(parse(CATALOG, &["CVE-2020-8203"]).unwrap(), None);
        assert!(parse(r#"{"vulnerabilities":[]}"#, &["CVE-2020-8203"]).is_err());
        assert!(parse("<html>", &["CVE-2020-8203"]).is_err());
        assert!(matches!(lookup(&["8.8.8.8"]).outcome, Outcome::Failed(_)));
    }
}
