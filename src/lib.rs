//! agentaudit: read-only audit of AI coding agent configuration. std only.
pub mod checks;
pub mod json;
mod npm;
mod orders;
pub mod scan;
pub mod secrets;
pub mod toml;
mod trojan;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    Low,
    Medium,
    High,
}

impl Sev {
    pub fn name(self) -> &'static str {
        match self {
            Sev::Low => "LOW",
            Sev::Medium => "MEDIUM",
            Sev::High => "HIGH",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub sev: Sev,
    pub file: String,
    pub line: usize,
    pub rule: &'static str,
    pub msg: String,
    pub fix: String,
}
