//! Local Ollama backend (`http://127.0.0.1:11434/api/chat`).

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::core::analysis::IndicatorKind;
use crate::intelligence::virustotal::Lookup;

use super::provider::{
    Assessment, SYSTEM_PROMPT, assessment_json_schema, evidence_payload, parse_assessment,
};

const DEFAULT_MODEL: &str = "qwen3.5:9b";
const DEFAULT_CHAT_URL: &str = "http://127.0.0.1:11434/api/chat";

#[derive(Deserialize)]
struct ChatResponse {
    message: Message,
}

#[derive(Deserialize)]
struct Message {
    content: String,
}

pub fn assess(indicator: &str, kind: IndicatorKind, lookup: &Lookup) -> Result<Assessment, String> {
    let model = std::env::var("OLLAMA_MODEL").unwrap_or_default();
    let model = match model.trim() {
        "" => DEFAULT_MODEL,
        name => name,
    };
    let chat_url = std::env::var("OLLAMA_URL").unwrap_or_default();
    let chat_url = match chat_url.trim() {
        "" => DEFAULT_CHAT_URL,
        url => url,
    };

    let config = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(5)))
        .timeout_global(Some(Duration::from_secs(180)))
        .max_redirects(0)
        .proxy(None)
        .build();
    let client = ureq::Agent::new_with_config(config);
    let send = |constrained| {
        client
            .post(chat_url)
            .send_json(chat_request(model, indicator, kind, lookup, constrained))
    };
    let response = match send(true) {
        // Some local Ollama runners cannot enforce a JSON schema.
        Err(ureq::Error::StatusCode(501)) => send(false),
        result => result,
    };
    let mut response = response.map_err(|error| match error {
        ureq::Error::StatusCode(404) => {
            format!("Ollama model {model} is unavailable. Run `ollama pull {model}`.")
        }
        ureq::Error::StatusCode(status) => format!("Ollama returned HTTP {status}."),
        ureq::Error::Timeout(_) => "Ollama timed out while generating the report.".into(),
        _ => "Could not reach Ollama. Start it with `ollama serve` and retry.".into(),
    })?;
    if !response.status().is_success() {
        return Err(format!("Ollama returned HTTP {}.", response.status()));
    }
    let response: ChatResponse = response
        .body_mut()
        .read_json()
        .map_err(|_| "Could not read the Ollama response.")?;
    parse_assessment(&response.message.content, "Ollama")
}

fn chat_request(
    model: &str,
    indicator: &str,
    kind: IndicatorKind,
    lookup: &Lookup,
    constrained: bool,
) -> Value {
    let evidence = evidence_payload(indicator, kind, lookup);
    let schema = assessment_json_schema();
    let mut request = json!({
        "model": model,
        "stream": false,
        "think": false,
        "options": { "temperature": 0, "num_predict": 1600 },
        "messages": [
            { "role": "system", "content": format!("{SYSTEM_PROMPT}\n{schema}") },
            { "role": "user", "content": evidence.to_string() }
        ]
    });
    if constrained {
        request["format"] = schema;
    }
    request
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_selected_virustotal_fields_as_model_evidence() {
        let lookup = Lookup {
            source_url: "https://www.virustotal.com/gui/domain/example.com".into(),
            attributes: Some(
                serde_json::from_value(json!({
                    "last_analysis_stats": { "malicious": 2, "undetected": 6 },
                    "reputation": -3,
                    "whois": "Raw third-party text"
                }))
                .unwrap(),
            ),
        };
        let request = chat_request(
            DEFAULT_MODEL,
            "example.com",
            IndicatorKind::Domain,
            &lookup,
            false,
        );
        let evidence: Value =
            serde_json::from_str(request["messages"][1]["content"].as_str().unwrap()).unwrap();

        assert_eq!(evidence["indicator"], "example.com");
        assert_eq!(evidence["virustotal"]["source_url"], lookup.source_url);
        let attributes = &evidence["virustotal"]["attributes"];
        assert_eq!(attributes["last_analysis_stats"]["malicious"], 2);
        assert_eq!(attributes["reputation"], -3);
        assert!(attributes.get("whois").is_none());
        assert!(request.get("format").is_none());
        assert!(
            request["messages"][0]["content"]
                .as_str()
                .unwrap()
                .contains("\"findings\"")
        );
    }
}
