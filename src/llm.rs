use crate::config::Llm;
use crate::model::Finding;
use serde::{Deserialize, Serialize};
use std::time::Duration;

const SYSTEM: &str = "You help a non-expert understand one home-network security finding. \
In two short sentences, say plainly what happened and what to do. \
Explain only the evidence given. Invent nothing, add no device or fact that is not listed. \
Answer directly with no preamble. /no_think";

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
        // Reasoning models (Qwen3, R1) spend tokens thinking before the answer;
        // too small a budget is all <think> and no reply. Leave room for both.
        max_tokens: 2000,
        messages: vec![
            Message { role: "system", content: SYSTEM.to_string() },
            Message { role: "user", content: user },
        ],
    };

    let client = reqwest::Client::builder().timeout(Duration::from_secs(60)).build()?;
    let mut req = client.post(format!("{}/chat/completions", llm.base_url.trim_end_matches('/')));
    if !llm.api_key.is_empty() {
        req = req.bearer_auth(&llm.api_key);
    }

    let reply: ChatReply = req.json(&body).send().await?.error_for_status()?.json().await?;
    let raw = reply
        .choices
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("model returned no choices"))?
        .message
        .content;
    let answer = strip_reasoning(&raw);
    if answer.is_empty() {
        anyhow::bail!("model returned no answer (only reasoning)");
    }
    Ok(answer)
}

/// Reasoning models (e.g. Qwen3, DeepSeek-R1) wrap hidden thinking in <think>
/// tags. Keep only the text after it; if the budget was all thinking, there is
/// no answer to keep.
fn strip_reasoning(s: &str) -> String {
    const CLOSE: &str = "</think>";
    if let Some(idx) = s.rfind(CLOSE) {
        s[idx + CLOSE.len()..].trim().to_string()
    } else if s.contains("<think>") {
        String::new()
    } else {
        s.trim().to_string()
    }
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

#[cfg(test)]
mod tests {
    use super::strip_reasoning;

    #[test]
    fn keeps_only_the_answer() {
        assert_eq!(strip_reasoning("<think>weighing it</think>\nUnplug it now."), "Unplug it now.");
        assert_eq!(strip_reasoning("A plain answer."), "A plain answer.");
        assert_eq!(strip_reasoning("<think>budget ran out mid-thought"), "");
    }
}
