use crate::model::Finding;

/// Runs a user-configured command when a finding is serious enough. This is the
/// enforcement seam: the command can block at a router, add a Pi-hole rule, or
/// anything else. Picket itself never blocks — it only invokes what you wire up.
///
/// The finding is passed as JSON in `PICKET_FINDING`, with the common fields
/// also in `PICKET_LEVEL`, `PICKET_DEVICE` and `PICKET_TITLE` for simple scripts.
pub fn run(command: &[String], f: &Finding) -> anyhow::Result<()> {
    let (prog, args) = command.split_first().ok_or_else(|| anyhow::anyhow!("empty action command"))?;
    let json = serde_json::to_string(f)?;
    let status = std::process::Command::new(prog)
        .args(args)
        .env("PICKET_FINDING", json)
        .env("PICKET_LEVEL", format!("{:?}", f.level).to_lowercase())
        .env("PICKET_DEVICE", &f.device)
        .env("PICKET_TITLE", &f.title)
        .status()?;
    if !status.success() {
        anyhow::bail!("action command exited with {:?}", status.code());
    }
    Ok(())
}
