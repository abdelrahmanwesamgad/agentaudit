//! Secret detection by shape. Returns kind + length only, never the value.
//! Heuristics adapted from the scanner in the sibling `scrubrun` project.

const PREFIXES: &[(&str, usize, &str)] = &[
    ("sk-", 20, "api key (sk-)"),
    ("sk_live_", 16, "stripe live key"),
    ("rk_live_", 16, "stripe restricted key"),
    ("ghp_", 30, "github token"),
    ("gho_", 30, "github token"),
    ("ghs_", 30, "github token"),
    ("github_pat_", 30, "github token"),
    ("glpat-", 20, "gitlab token"),
    ("xoxb-", 20, "slack token"),
    ("xoxp-", 20, "slack token"),
    ("AKIA", 20, "aws access key id"),
    ("AIza", 35, "google api key"),
];

fn entropy(s: &str) -> f64 {
    let mut c = [0usize; 256];
    for b in s.bytes() {
        c[b as usize] += 1;
    }
    c.iter().filter(|&&n| n > 0).map(|&n| { let p = n as f64 / s.len() as f64; -p * p.log2() }).sum()
}

fn is_tok(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-+/=.".contains(c)
}

pub fn is_placeholder(v: &str) -> bool {
    v.starts_with("${") || v.starts_with("{{") || v.starts_with('<') || v.starts_with("$(") || v.starts_with('$') || v.contains("REDACTED")
}

/// (kind, value length, is_strong). `strong` = known prefix / private key / named assignment.
pub fn scan_line(line: &str) -> Vec<(String, usize, bool)> {
    let mut out = vec![];
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
        out.push(("private key block".to_string(), 0, true));
    }
    if let Some((k, v)) = line.split_once(['=', ':']) {
        let ku = k.to_ascii_uppercase();
        if ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD"].iter().any(|w| ku.contains(w)) {
            let v = v.trim().trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
            if v.len() >= 12 && !is_placeholder(v) && !v.contains(' ') {
                out.push(("secret-named assignment".to_string(), v.len(), true));
            }
        }
    }
    for tok in line.split(|c: char| !is_tok(c)).filter(|t| t.len() >= 20) {
        // `NAME=sk-...` and `https://ghp_...@host` are one token
        let parts = || tok.split(['=', '/']);
        if let Some((_, _, k)) = PREFIXES.iter().find(|(p, n, _)| parts().any(|t| t.starts_with(p) && t.len() >= *n)) {
            out.push((k.to_string(), tok.len(), true));
        } else if parts().any(|t| t.starts_with("eyJ") && t.matches('.').count() == 2 && t.len() >= 30) {
            out.push(("jwt".to_string(), tok.len(), true));
        } else if tok.len() >= 32
            && tok.chars().any(|c| c.is_ascii_digit())
            && tok.chars().any(|c| c.is_ascii_alphabetic())
            && !tok.contains("..")
            && !tok.starts_with('/')
            && entropy(tok) >= 4.2
        {
            out.push(("high-entropy string".to_string(), tok.len(), false));
        }
    }
    out
}
