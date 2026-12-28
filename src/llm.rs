use crate::config::Llm;
use crate::model::Finding;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const SYSTEM: &str = "You help a non-expert understand one home-network security finding. \
In two short sentences, say plainly what happened and what to do. \
Explain only the evidence given. Invent nothing, add no device or fact that is not listed.";

/// Asks the configured OpenAI-compatible endpoint to explain a finding in plain
/// words. The model only narrates evidence that a detector already produced; it
/// never decides and never adds facts. On any error the finding keeps its facts
/// and simply shows no explanation.
pub async fn explain(llm: &Llm, finding: &Finding) -> anyhow::Result<String> {
    let user = format!(
        "Finding: {}\nDevice: {}\nEvidence:\n- {}",
        finding.title,
        finding.device,
        finding.evidence.join("\n- ")
    );

    let body = ChatRequest {
        model: &llm.model,
        temperature: 0.2,
        max_tokens: 200,
        messages: vec![
            Message { role: "system", content: SYSTEM.to_string() },
            Message { role: "user", content: user },
        ],
    };

    let client = reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?;
    let mut req = client.post(format!("{}/chat/completions", llm.base_url.trim_end_matches('/')));
    if !llm.api_key.is_empty() {
        req = req.bearer_auth(&llm.api_key);
    }

    let reply: ChatReply = req.json(&body).send().await?.error_for_status()?.json().await?;
    reply
        .choices
        .into_iter()
        .next()
        .map(|c| c.message.content.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("model returned no text"))
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    temperature: f32,
    max_tokens: u32,
    messages: Vec<Message>,
}

#[derive(Serialize)]
struct Message {
    role: &'static str,
    content: String,
}

#[derive(Deserialize)]
struct ChatReply {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ReplyMessage,
}

#[derive(Deserialize)]
struct ReplyMessage {
    content: String,
}
