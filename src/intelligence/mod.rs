//! Shared evidence contract: every intelligence source answers with a [`SourceReport`].
//!
//! Sources only state facts. Risk scoring, running sources concurrently, and caching belong
//! to the callers.

// The analysis pipeline does not consume the contract yet.
#[allow(dead_code)]
pub mod cisa;
#[allow(dead_code)]
pub mod nvd;
#[allow(dead_code)]
pub mod osv;
pub mod virustotal;

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What one source said about one indicator.
#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct SourceReport {
    /// Display name, such as "NVD".
    pub source: String,
    /// Unix time in seconds when the source answered, kept when served from a cache.
    pub fetched_at: u64,
    pub outcome: Outcome,
}

#[allow(dead_code)]
impl SourceReport {
    fn new(source: &str, result: Result<Option<Findings>, String>) -> Self {
        Self {
            source: source.into(),
            fetched_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs()),
            outcome: match result {
                Ok(Some(findings)) => Outcome::Found(findings),
                Ok(None) => Outcome::NotFound,
                Err(message) => Outcome::Failed(message),
            },
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Found(Findings),
    /// The source answered and has no entry. This never means "safe".
    NotFound,
    /// The source did not answer. The analysis continues and the message is shown as a gap.
    Failed(String),
}

/// Checks a package such as `lodash@4.17.20` in OSV.dev and the CVEs found there in CISA KEV.
#[allow(dead_code)]
pub fn lookup_package(package: &str) -> Vec<SourceReport> {
    let (report, cves) = osv::lookup(package);
    let mut reports = vec![report];
    if !cves.is_empty() {
        let cves: Vec<&str> = cves.iter().map(String::as_str).collect();
        reports.push(cisa::lookup(&cves));
    }
    reports
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Findings {
    /// Normalized facts, shown as evidence and used by deterministic risk rules.
    pub facts: Vec<Fact>,
    /// Source data for the model, already trimmed by the source to what is relevant.
    pub context: Value,
    pub references: Vec<Reference>,
    /// What the source could not tell, such as a missing CVSS score.
    pub gaps: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Reference {
    pub name: String,
    pub url: String,
}

#[allow(dead_code)]
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Fact {
    Description {
        text: String,
    },
    Cvss {
        version: String,
        score: f64,
        severity: String,
        vector: String,
    },
    AffectedVersions {
        product: String,
        /// Readable ranges, such as ">= 2.13.0, < 2.15.0".
        versions: Vec<String>,
    },
    /// An upgrade that has no known vulnerabilities.
    FixedIn {
        package: String,
        version: String,
    },
    ActivelyExploited {
        cve: String,
        /// Date the vulnerability was added to the catalog, as YYYY-MM-DD. Empty when missing.
        since: String,
        required_action: String,
    },
    /// A known vulnerability of a package.
    Advisory {
        id: String,
        cves: Vec<String>,
        summary: String,
        /// "low", "medium", "high", "critical", or "unknown".
        severity: String,
        fixed_in: Option<String>,
    },
    ScannerVerdicts {
        malicious: u32,
        suspicious: u32,
        harmless: u32,
        undetected: u32,
    },
    /// Community score, negative when the community considers the indicator harmful.
    Reputation {
        score: i32,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prints live results for the CVE in the `CVE` environment variable.
    #[test]
    #[ignore = "requires network access to NVD and CISA"]
    fn live_cve() {
        let _ = dotenvy::dotenv();
        let cve = std::env::var("CVE").unwrap_or_else(|_| "CVE-2021-44228".into());
        for report in [nvd::lookup(&cve), cisa::lookup(&[&cve])] {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            assert!(!matches!(report.outcome, Outcome::Failed(_)));
        }
    }

    /// Prints live results for the package in the `PACKAGE` environment variable.
    #[test]
    #[ignore = "requires network access to OSV.dev and CISA"]
    fn live_package() {
        let package = std::env::var("PACKAGE").unwrap_or_else(|_| "lodash@4.17.20".into());
        for report in lookup_package(&package) {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            assert!(!matches!(report.outcome, Outcome::Failed(_)));
        }
    }
}
