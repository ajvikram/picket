use crate::model::{Finding, Level};

/// Pushes a finding to a webhook so a headless, always-on picket can reach you.
/// The body is plain text, which an ntfy topic or any webhook accepts.
pub async fn send(webhook: &str, f: &Finding) -> anyhow::Result<()> {
    let body = format!(
        "[{}] {}\n{}",
        word(f.level),
        f.title,
        f.explain.clone().unwrap_or_else(|| f.evidence.join("; "))
    );
    reqwest::Client::new()
        .post(webhook)
        .header("Title", "Picket")
        .body(body)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

/// Pushes a plain line to the webhook, for the periodic digest.
pub async fn send_text(webhook: &str, body: &str) -> anyhow::Result<()> {
    reqwest::Client::new()
        .post(webhook)
        .header("Title", "Picket")
        .body(body.to_string())
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

fn word(level: Level) -> &'static str {
    match level {
        Level::Look => "look",
        Level::Fix => "fix",
        Level::Act => "act",
    }
}
