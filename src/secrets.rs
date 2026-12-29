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
    ("pypi-AgEI", 50, "pypi token"),
    ("xapp-", 40, "slack app token"),
    // from here on the rest of the key is letters and digits only, which keeps `hf_some_function_name` out
    ("ghu_", 40, "github token"),
    ("ghr_", 40, "github token"),
    ("npm_", 40, "npm token"),
    ("hf_", 37, "hugging face token"),
    ("gsk_", 50, "groq api key"),
    ("ASIA", 20, "aws temporary key id"),
    ("shpat_", 38, "shopify token"),
    ("dop_v1_", 70, "digitalocean token"),
    ("whsec_", 38, "stripe webhook secret"),
];
const ALNUM_FROM: &str = "ghu_";

/// A secret-like item found on one line. Only the shape is kept; the value itself is dropped.
#[derive(Clone, Debug)]
pub struct Hit {
    pub kind: String,
    pub len: usize,
    pub strong: bool,
    /// A known key format or private key block, as opposed to a secret-named variable.
    pub provider: bool,
    /// A Google API key (either a token or the value of a named assignment).
    pub google: bool,
    /// A secret-named assignment whose value is words that describe the key itself.
    pub self_words: bool,
}

/// The kind of a known key format, if `t` is one.
fn known_key(t: &str) -> Option<&'static str> {
    // `sk-ant-your-key-here` in instructions
    if ["your-", "your_"].iter().any(|w| t.to_ascii_lowercase().contains(w)) {
        return None;
    }
    let strict = PREFIXES.iter().position(|(p, ..)| *p == ALNUM_FROM).unwrap_or(PREFIXES.len());
    PREFIXES.iter().enumerate().find_map(|(i, (p, n, kind))| {
        let rest = t.strip_prefix(p)?;
        let rest_ok = i < strict || rest.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()).bytes().all(|b| b.is_ascii_alphanumeric());
        (t.len() >= *n && rest_ok).then_some(*kind)
    })
}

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

/// Placeholder values, variable references and secret-store references.
pub fn is_placeholder(v: &str) -> bool {
    // `YOUR_API_KEY_HERE`, `OPENAI_API_KEY` (a variable's name), `your-key-here`
    let name = v.contains('_') && v.bytes().all(|c| c.is_ascii_uppercase() || c == b'_');
    let lv = v.to_ascii_lowercase();
    let yours = v.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("your_") || p.eq_ignore_ascii_case("your-"));
    if name || yours {
        return true;
    }
    v.starts_with("${") || v.starts_with("{{") || v.starts_with('<') || v.starts_with("$(") || v.starts_with('$') || v.contains("REDACTED")
        || lv.contains("${") || lv.contains("$(") || lv.contains("{{")
        || lv.contains("op://") || lv.contains("vault:") || lv.contains("aws-sm://") || lv.contains("gcp-sm://")
        || lv.contains("doppler") || lv.contains("dp.st.")
        || lv.contains("your-") || lv.contains("your_")
}

/// Documentation keys (`...EXAMPLE`, `sk-xxxx`), repeated or masked values.
fn is_documentation_value(v: &str) -> bool {
    let up = v.to_ascii_uppercase();
    if up.ends_with("EXAMPLE") {
        return true;
    }
    for (p, ..) in PREFIXES {
        if let Some(rest) = v.strip_prefix(p) {
            // `sk-ant-api03-REPLACE_ME`; a whole word between dashes does not happen by chance in a real key
            let says_so = rest.to_ascii_lowercase().split(['-', '_', '.']).any(|w| ["replace", "placeholder", "example", "dummy", "changeme"].contains(&w));
            if says_so || !rest.is_empty() && (is_repeated_or_masked(rest) || rest.chars().all(|c| matches!(c, 'x' | 'X' | '*' | '.'))) {
                return true;
            }
        }
    }
    if let Some((_, tail)) = v.rsplit_once(['-', '_']) {
        if tail.len() >= 4 && tail.chars().all(|c| matches!(c, 'x' | 'X' | '*' | '.' | '0')) {
            return true;
        }
    }
    is_repeated_or_masked(v)
}

fn is_repeated_or_masked(v: &str) -> bool {
    let v = v.trim().trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
    if v.is_empty() {
        return true;
    }
    if v.chars().all(|c| matches!(c, 'x' | 'X' | '*' | '.' | '#' | '_' | '-' | '?' | ' ' | '•')) {
        return true;
    }
    let core: Vec<char> = v.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    core.is_empty() || core.iter().all(|&c| c == core[0])
}

/// Public keys (SubjectPublicKeyInfo base64, ssh public keys).
fn is_public_key_value(v: &str) -> bool {
    ["MIIBIjANBg", "MFkwEwYH", "MCowBQYD"].iter().any(|p| v.starts_with(p))
        || ["AAAAB3NzaC1yc2E", "AAAAC3NzaC1lZDI1NTE5"].iter().any(|p| v.starts_with(p))
}

/// An http(s) address without a password, a query or a long random part: `https://hooks.slack.com/services/T0/B0/<24 characters>` is a secret.
fn is_plain_http_url(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    let rest = if low.starts_with("https://") {
        &s[8..]
    } else if low.starts_with("http://") {
        &s[7..]
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#', ' ', '"', '\'', ')', '}', ',', ';', '>']).next().unwrap_or("");
    let has_password = authority.rsplit_once('@').is_some_and(|(user, _)| user.contains(':'));
    let random = |p: &str| p.len() >= 16 && p.bytes().any(|c| c.is_ascii_digit()) && p.bytes().any(|c| c.is_ascii_alphabetic());
    !has_password && !rest.contains('?') && !rest.split('/').skip(1).any(random)
}

fn plain_url_spans(line: &str) -> Vec<(usize, usize)> {
    let lower = line.to_ascii_lowercase();
    let mut spans = vec![];
    for scheme in ["https://", "http://"] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(scheme) {
            let start = from + rel;
            let end = line[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | '}' | ',' | ';' | '>'))
                .map_or(line.len(), |e| start + e);
            if is_plain_http_url(&line[start..end]) {
                spans.push((start, end));
            }
            from = start + scheme.len();
            if from >= lower.len() {
                break;
            }
        }
    }
    spans
}

fn inside(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    spans.iter().any(|&(a, b)| start < b && a < end)
}

fn word_parts(v: &str) -> Vec<String> {
    let mut words = vec![];
    for seg in v.split(['_', '-', '.']).filter(|s| !s.is_empty()) {
        let chars: Vec<char> = seg.chars().collect();
        let mut cur = String::new();
        for (i, ch) in chars.iter().enumerate() {
            if ch.is_uppercase() && !cur.is_empty() {
                let prev = chars[i - 1];
                let next = chars.get(i + 1).copied();
                if prev.is_lowercase() || next.is_some_and(|n| n.is_lowercase()) {
                    words.push(cur.to_ascii_lowercase());
                    cur.clear();
                }
            }
            cur.push(*ch);
        }
        if !cur.is_empty() {
            words.push(cur.to_ascii_lowercase());
        }
    }
    words
}

/// Values made of ordinary words that describe themselves (`wifi_password`, `the-api-key`).
fn is_self_naming_words(v: &str, key: &str) -> bool {
    let low = v.to_ascii_lowercase();
    if low.contains("changeme") {
        return true;
    }
    let only_word_chars = !v.is_empty() && v.chars().all(|c| c.is_ascii_alphabetic() || matches!(c, '_' | '-' | '.'));
    if !only_word_chars {
        return false;
    }
    let words = word_parts(v);
    if words.len() < 2 {
        return matches!(low.as_str(), "secret" | "password" | "passwd" | "token" | "default" | "example" | "sample" | "placeholder" | "test");
    }
    const HINTS: &[&str] = &[
        "secret", "key", "token", "password", "passwd", "pass", "here", "change", "changeme", "default", "example", "sample",
        "placeholder", "test", "fake", "demo", "dummy", "local", "wifi", "cookie", "blob", "store", "access", "smtp", "api", "auth",
    ];
    if words.iter().any(|w| HINTS.contains(&w.as_str())) {
        return true;
    }
    let key_words: Vec<String> = key
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() > 2)
        .map(String::from)
        .collect();
    words.iter().any(|w| key_words.iter().any(|k| k == w))
}

/// `-----BEGIN RSA PRIVATE KEY-----`, not the pattern `-----BEGIN (?:RSA )?PRIVATE KEY-----` that looks for it.
fn has_key_marker(line: &str) -> bool {
    line.split("-----BEGIN ").skip(1).any(|r| r.split_once("PRIVATE KEY-----").is_some_and(|(kind, _)| kind.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')))
}

/// Detailed hits for one line. Documentation keys, public keys, references and credentials-free URLs are dropped here.
pub fn scan_line_hits(line: &str) -> Vec<Hit> {
    let mut out = vec![];
    if has_key_marker(line) {
        out.push(Hit {
            kind: "private key block".to_string(),
            len: 0,
            strong: true,
            provider: true,
            google: false,
            self_words: false,
        });
    }
    let mut named_value: Option<String> = None;
    if let Some((k, raw)) = line.split_once(['=', ':']) {
        let ku = k.to_ascii_uppercase();
        if ["KEY", "SECRET", "TOKEN", "PASSWORD", "PASSWD"].iter().any(|w| ku.contains(w)) {
            let v = raw.trim().trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
            if v.len() >= 12 && !v.contains(' ') {
                named_value = Some(v.to_string());
                let suppressed = is_placeholder(v)
                    || is_documentation_value(v)
                    || is_public_key_value(v)
                    || is_plain_http_url(v);
                if !suppressed {
                    let provider = known_key(v).is_some();
                    let google = v.starts_with("AIza");
                    let self_words = is_self_naming_words(v, k);
                    out.push(Hit {
                        kind: "secret-named assignment".to_string(),
                        len: v.len(),
                        strong: true,
                        provider,
                        google,
                        self_words,
                    });
                }
            }
        }
    }

    // tokens with their byte offsets, to skip pieces of URLs or suppressed references
    let mut tokens = vec![];
    let mut start: Option<usize> = None;
    for (i, c) in line.char_indices() {
        if is_tok(c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            tokens.push((s, &line[s..i]));
        }
    }
    if let Some(s) = start {
        tokens.push((s, &line[s..]));
    }
    let url_spans = plain_url_spans(line);
    let ssh_public = line.contains("ssh-rsa ") || line.contains("ssh-ed25519 ");
    let reference_line = line.to_ascii_lowercase();
    let has_store_ref = ["op://", "vault:", "aws-sm://", "gcp-sm://", "doppler", "${", "$(", "{{"]
        .iter()
        .any(|m| reference_line.contains(m));

    for (tok_start, tok) in tokens.into_iter().filter(|(_, t)| t.len() >= 20) {
        let tok_end = tok_start + tok.len();
        let parts = || tok.split(['=', '/']);
        let known = parts().find_map(|p| known_key(p).map(|k| (p, k)));
        if let Some((value, k)) = known {
            if is_documentation_value(value) {
                continue;
            }
            let google = k == "google api key" || value.starts_with("AIza");
            out.push(Hit {
                kind: k.to_string(),
                len: tok.len(),
                strong: true,
                provider: true,
                google,
                self_words: false,
            });
            continue;
        }
        if parts().any(|p| p.starts_with("eyJ") && p.matches('.').count() == 2 && p.len() >= 30) {
            out.push(Hit {
                kind: "jwt".to_string(),
                len: tok.len(),
                strong: true,
                provider: false,
                google: false,
                self_words: false,
            });
            continue;
        }
        if is_public_key_value(tok)
            || tok.split('=').any(is_public_key_value)
            || (ssh_public && tok.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)))
        {
            continue;
        }
        let part_of_named = named_value.as_deref().is_some_and(|v| tok.contains(v) || v.contains(tok));
        let in_angle = line[..tok_start].ends_with('<') && line[tok_end..].starts_with('>');
        if tok.len() >= 32
            && tok.chars().any(|c| c.is_ascii_digit())
            && tok.chars().any(|c| c.is_ascii_alphabetic())
            && !tok.contains("..")
            && !tok.starts_with('/')
            && !is_documentation_value(tok)
            && !part_of_named
            && !in_angle
            && !(has_store_ref && !tok.starts_with("eyJ"))
            && !inside(&url_spans, tok_start, tok_end)
            && entropy(tok) >= 4.2
        {
            out.push(Hit {
                kind: "high-entropy string".to_string(),
                len: tok.len(),
                strong: false,
                provider: false,
                google: false,
                self_words: false,
            });
        }
    }
    out
}

/// (kind, value length, is_strong). `strong` = known prefix / private key / named assignment.
pub fn scan_line(line: &str) -> Vec<(String, usize, bool)> {
    scan_line_hits(line).into_iter().map(|h| (h.kind, h.len, h.strong)).collect()
}
