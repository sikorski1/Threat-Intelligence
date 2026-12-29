//! Active exploitation status from the CISA Known Exploited Vulnerabilities catalog.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::json;

use super::{Fact, Findings, Reference, SourceReport};
use crate::core::analysis::IndicatorKind;

const SOURCE: &str = "CISA KEV";
/// CISA publishes the whole catalog (about 2 MB) and has no lookup for a single CVE.
const CATALOG_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const MAX_CATALOG_AGE: u64 = 60 * 60;

/// The last downloaded catalog, shared by every lookup while the app runs.
static CACHE: Mutex<Option<Arc<Catalog>>> = Mutex::new(None);

/// The whole catalog. Callers that keep it longer can use [`Catalog::download`] themselves.
#[derive(Deserialize)]
pub struct Catalog {
    vulnerabilities: Vec<Entry>,
    /// Unix time in seconds of the download.
    #[serde(skip)]
    fetched_at: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    #[serde(rename = "cveID")]
    cve_id: String,
    // Optional, so that one incomplete entry does not make the whole catalog unreadable.
    vulnerability_name: Option<String>,
    date_added: Option<String>,
    required_action: Option<String>,
    due_date: Option<String>,
    known_ransomware_campaign_use: Option<String>,
}

/// Checks all CVEs in the catalog, which is downloaded at most once an hour.
///
/// `NotFound` means CISA has not confirmed exploitation, not that there is none.
pub fn lookup(cves: &[&str]) -> SourceReport {
    let cves: Vec<&str> = cves.iter().map(|cve| cve.trim()).collect();
    let is_cve = |cve: &&str| IndicatorKind::detect(cve) == IndicatorKind::Cve;
    if cves.is_empty() || !cves.iter().all(is_cve) {
        let message = "CISA KEV lookup supports CVE identifiers only.";
        return SourceReport::new(SOURCE, Err(message.into()));
    }
    match cached_catalog() {
        Ok(catalog) => SourceReport {
            fetched_at: catalog.fetched_at,
            ..SourceReport::new(SOURCE, Ok(catalog.find(&cves)))
        },
        Err(message) => SourceReport::new(SOURCE, Err(message)),
    }
}

/// Failed downloads are not kept, so the next lookup tries again.
fn cached_catalog() -> Result<Arc<Catalog>, String> {
    // Held during the download, so that concurrent lookups wait for it instead of repeating it.
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(catalog) = cache.as_ref().filter(|catalog| catalog.is_fresh(now())) {
        return Ok(catalog.clone());
    }
    let catalog = Arc::new(Catalog::download()?);
    *cache = Some(catalog.clone());
    Ok(catalog)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

impl Catalog {
    pub fn download() -> Result<Self, String> {
        let mut catalog = Self::parse(&fetch()?)?;
        catalog.fetched_at = now();
        Ok(catalog)
    }

    pub fn parse(body: &str) -> Result<Self, String> {
        let catalog: Self =
            serde_json::from_str(body).map_err(|_| "Could not read the CISA KEV catalog.")?;
        // An empty catalog is a broken download, not proof that a CVE is unlisted.
        if catalog.vulnerabilities.is_empty() {
            return Err("The CISA KEV catalog is empty.".into());
        }
        Ok(catalog)
    }

    /// Returns `None` when the catalog lists none of the CVEs.
    pub fn find(&self, cves: &[&str]) -> Option<Findings> {
        let listed: Vec<&Entry> = self
            .vulnerabilities
            .iter()
            .filter(|entry| {
                cves.iter()
                    .any(|cve| entry.cve_id.eq_ignore_ascii_case(cve))
            })
            .collect();
        (!listed.is_empty()).then(|| findings(&listed))
    }

    fn is_fresh(&self, now: u64) -> bool {
        now.checked_sub(self.fetched_at)
            .is_some_and(|age| age < MAX_CATALOG_AGE)
    }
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

fn findings(entries: &[&Entry]) -> Findings {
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
            name: if entries.len() > 1 {
                format!("{SOURCE} · {}", entry.cve_id)
            } else {
                SOURCE.into()
            },
            url: format!(
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={}",
                entry.cve_id
            ),
        })
        .collect();
    let facts = entries
        .iter()
        .map(|entry| Fact::ActivelyExploited {
            cve: entry.cve_id.clone(),
            since: entry.date_added.clone().unwrap_or_default(),
            required_action: entry.required_action.clone().unwrap_or_default(),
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
        let findings = Catalog::parse(CATALOG)
            .unwrap()
            .find(&["CVE-2020-8203", "cve-2021-44228"])
            .unwrap();
        assert!(matches!(
            &findings.facts[0],
            Fact::ActivelyExploited { cve, since, required_action }
                if cve == "CVE-2021-44228" && since == "2021-12-10" && !required_action.is_empty()
        ));
        assert_eq!(findings.context[0]["used_in_ransomware_campaigns"], "Known");
        assert_eq!(findings.facts.len(), 1);
        assert_eq!(findings.references[0].name, "CISA KEV");
        assert!(findings.references[0].url.ends_with("CVE-2021-44228"));
    }

    #[test]
    fn separates_unlisted_cves_from_failures() {
        assert_eq!(
            Catalog::parse(CATALOG).unwrap().find(&["CVE-2020-8203"]),
            None
        );
        assert!(Catalog::parse(r#"{"vulnerabilities":[]}"#).is_err());
        assert!(Catalog::parse("<html>").is_err());
        assert!(matches!(lookup(&["8.8.8.8"]).outcome, Outcome::Failed(_)));
    }

    #[test]
    fn reads_incomplete_entries_and_names_each_cve() {
        let body = r#"{"vulnerabilities":[
            {"cveID":"CVE-2021-0001","dateAdded":"2021-11-03","requiredAction":"Update."},
            {"cveID":"CVE-2021-0002","dateAdded":null}
        ]}"#;
        let findings = Catalog::parse(body)
            .unwrap()
            .find(&["CVE-2021-0001", "CVE-2021-0002"])
            .unwrap();
        let names: Vec<&str> = findings
            .references
            .iter()
            .map(|reference| reference.name.as_str())
            .collect();
        assert_eq!(
            names,
            ["CISA KEV · CVE-2021-0001", "CISA KEV · CVE-2021-0002"]
        );
    }

    #[test]
    fn refreshes_an_old_catalog() {
        let mut catalog = Catalog::parse(CATALOG).unwrap();
        catalog.fetched_at = 1_000;
        assert!(catalog.is_fresh(1_000 + MAX_CATALOG_AGE - 1));
        assert!(!catalog.is_fresh(1_000 + MAX_CATALOG_AGE));
        assert!(!catalog.is_fresh(999));
    }
}
