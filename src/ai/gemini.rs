//! Google Gemini Developer API backend (e.g. `gemini-2.5-flash` / `gemini-2.5-flash-lite`)
//! configured via `AI_PROVIDER=gemini` and `GEMINI_API_KEY` in `.env`.

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::core::analysis::IndicatorKind;
use crate::intelligence::virustotal::Lookup;

use super::provider::{
    Assessment, SYSTEM_PROMPT, assessment_json_schema, evidence_payload, parse_assessment,
};

const DEFAULT_MODEL: &str = "gemini-2.5-flash";
const API_BASE: &str = "https://generativelanguage.googleapis.com/v1beta/models";

#[derive(Deserialize)]
struct GenerateContentResponse {
    #[serde(default)]
    candidates: Vec<Candidate>,
}

#[derive(Deserialize)]
struct Candidate {
    content: Option<Content>,
}

#[derive(Deserialize)]
struct Content {
    #[serde(default)]
    parts: Vec<Part>,
}

#[derive(Deserialize)]
struct Part {
    text: Option<String>,
}

pub fn assess(indicator: &str, kind: IndicatorKind, lookup: &Lookup) -> Result<Assessment, String> {
    let api_key = std::env::var("GEMINI_API_KEY").unwrap_or_default();
    let api_key = api_key.trim();
    if api_key.is_empty() {
        return Err("Set GEMINI_API_KEY in .env (from Google AI Studio) to use Gemini.".into());
    }

    let model = std::env::var("GEMINI_MODEL").unwrap_or_default();
    let model = match model.trim() {
        "" => DEFAULT_MODEL,
        name => name,
    };

    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(Duration::from_secs(60)))
        .max_redirects(0)
        .https_only(true)
        .build();
    let client = ureq::Agent::new_with_config(config);

    let url = format!("{API_BASE}/{model}:generateContent");
    let mut response = client
        .post(&url)
        .header("x-goog-api-key", api_key)
        .send_json(generate_request(indicator, kind, lookup))
        .map_err(|error| match error {
            ureq::Error::StatusCode(401 | 403) => {
                "Gemini rejected GEMINI_API_KEY. Verify your key in Google AI Studio.".into()
            }
            ureq::Error::StatusCode(404) => {
                format!("Gemini model {model:?} was not found. Check GEMINI_MODEL in .env.")
            }
            ureq::Error::StatusCode(429) => {
                "Gemini API rate limit or quota exceeded. Wait a moment or switch to Ollama.".into()
            }
            ureq::Error::StatusCode(status) => format!("Gemini API returned HTTP {status}."),
            ureq::Error::Timeout(_) => "Gemini API timed out while generating the report.".into(),
            _ => "Could not reach Gemini API. Check your network connection and retry.".into(),
        })?;

    if !response.status().is_success() {
        return Err(format!("Gemini API returned HTTP {}.", response.status()));
    }

    let parsed: GenerateContentResponse = response
        .body_mut()
        .read_json()
        .map_err(|_| "Could not read the Gemini API response.")?;
    let text = extract_text(&parsed)
        .ok_or_else(|| "Gemini returned an empty response for this indicator.".to_string())?;

    parse_assessment(&text, "Gemini")
}

fn extract_text(response: &GenerateContentResponse) -> Option<String> {
    let parts = &response.candidates.first()?.content.as_ref()?.parts;
    let joined: String = parts.iter().filter_map(|p| p.text.as_deref()).collect();
    (!joined.trim().is_empty()).then_some(joined)
}

/// Gemini's `responseSchema` uses OpenAPI 3.0 uppercase type names and `nullable: true`.
fn gemini_response_schema() -> Value {
    json!({
        "type": "OBJECT",
        "properties": {
            "score": { "type": "INTEGER", "nullable": true },
            "confidence": { "type": "STRING", "enum": ["low", "medium", "high"] },
            "verdict": { "type": "STRING" },
            "summary": { "type": "STRING" },
            "findings": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "properties": {
                        "title": { "type": "STRING" },
                        "detail": { "type": "STRING" },
                        "severity": {
                            "type": "STRING",
                            "enum": ["unknown", "low", "medium", "high", "critical"]
                        }
                    },
                    "required": ["title", "detail", "severity"]
                }
            },
            "hypotheses": { "type": "ARRAY", "items": { "type": "STRING" } },
            "gaps": { "type": "ARRAY", "items": { "type": "STRING" } },
            "recommendations": { "type": "ARRAY", "items": { "type": "STRING" } }
        },
        "required": [
            "score",
            "confidence",
            "verdict",
            "summary",
            "findings",
            "hypotheses",
            "gaps",
            "recommendations"
        ]
    })
}

fn generate_request(indicator: &str, kind: IndicatorKind, lookup: &Lookup) -> Value {
    let evidence = evidence_payload(indicator, kind, lookup);
    let schema_doc = assessment_json_schema();
    json!({
        "systemInstruction": {
            "parts": [{ "text": format!("{SYSTEM_PROMPT}\n{schema_doc}") }]
        },
        "contents": [{
            "role": "user",
            "parts": [{ "text": evidence.to_string() }]
        }],
        "generationConfig": {
            "temperature": 0,
            "maxOutputTokens": 1600,
            "responseMimeType": "application/json",
            "responseSchema": gemini_response_schema()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_structured_gemini_request_with_nullable_score_schema() {
        let lookup = Lookup {
            source_url: "https://www.virustotal.com/gui/ip-address/8.8.8.8".into(),
            attributes: None,
        };
        let req = generate_request("8.8.8.8", IndicatorKind::Ipv4, &lookup);

        assert_eq!(
            req["generationConfig"]["responseMimeType"],
            "application/json"
        );
        assert_eq!(
            req["generationConfig"]["responseSchema"]["properties"]["score"]["nullable"],
            true
        );
        let user_text = req["contents"][0]["parts"][0]["text"].as_str().unwrap();
        let evidence: Value = serde_json::from_str(user_text).unwrap();
        assert_eq!(evidence["indicator"], "8.8.8.8");
        assert_eq!(evidence["indicator_type"], "IPv4");
    }

    #[test]
    fn parses_gemini_candidate_parts_into_assessment() {
        let body = json!({
            "candidates": [{
                "content": {
                    "parts": [{
                        "text": "{\"score\":12,\"confidence\":\"high\",\"verdict\":\"Likely benign\",\"summary\":\"Clean scanners.\",\"findings\":[],\"hypotheses\":[],\"gaps\":[],\"recommendations\":[\"No action needed.\"]}"
                    }]
                }
            }]
        });
        let resp: GenerateContentResponse = serde_json::from_value(body).unwrap();
        let raw = extract_text(&resp).unwrap();
        let assessment = parse_assessment(&raw, "Gemini").unwrap();
        assert_eq!(assessment.score, Some(12));
        assert_eq!(assessment.verdict, "Likely benign");
    }
}
