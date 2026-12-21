//! Minimal JSON parser that keeps line numbers. Accepts a BOM, comments and trailing commas, as VS Code-style configs do.
pub enum V {
    Null,
    Bool(bool),
    Num,
    Str(String),
    Arr(Vec<N>),
    Obj(Vec<(String, N)>),
}
pub struct N {
    pub line: usize,
    pub v: V,
}

impl N {
    pub fn get(&self, k: &str) -> Option<&N> {
        match &self.v {
            // last duplicate wins, like JSON.parse: the agent sees that one
            V::Obj(o) => o.iter().rev().find(|(key, _)| key == k).map(|(_, n)| n),
            _ => None,
        }
    }
    pub fn str(&self) -> Option<&str> {
        match &self.v {
            V::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn arr(&self) -> &[N] {
        match &self.v {
            V::Arr(a) => a,
            _ => &[],
        }
    }
    pub fn obj(&self) -> &[(String, N)] {
        match &self.v {
            V::Obj(o) => o,
            _ => &[],
        }
    }
    pub fn is_true(&self) -> bool {
        matches!(self.v, V::Bool(true))
    }
    /// Visit every object member (key, value) anywhere in the tree.
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a str, &'a N)) {
        match &self.v {
            V::Obj(o) => {
                for (k, n) in o {
                    f(k, n);
                    n.walk(f);
                }
            }
            V::Arr(a) => a.iter().for_each(|n| n.walk(f)),
            _ => {}
        }
    }
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
    line: usize,
}

pub fn parse(s: &str) -> Result<N, (usize, String)> {
    let mut p = P { b: s.trim_start_matches('\u{FEFF}').as_bytes(), i: 0, line: 1 };
    let n = p.value(0)?;
    p.ws();
    if p.i < p.b.len() {
        return Err((p.line, "trailing data".into()));
    }
    Ok(n)
}

impl P<'_> {
    fn err<T>(&self, m: &str) -> Result<T, (usize, String)> {
        Err((self.line, m.to_string()))
    }
    fn ws(&mut self) {
        while let Some(&c) = self.b.get(self.i) {
            match c {
                b'\n' => self.line += 1,
                b' ' | b'\t' | b'\r' => {}
                b'/' if self.b.get(self.i + 1) == Some(&b'/') => {
                    while self.b.get(self.i).is_some_and(|c| *c != b'\n') {
                        self.i += 1;
                    }
                    continue;
                }
                b'/' if self.b.get(self.i + 1) == Some(&b'*') => {
                    // unterminated comment: leave it, the caller reports a syntax error
                    let Some(n) = self.b[self.i + 2..].windows(2).position(|w| w == b"*/") else { break };
                    let end = self.i + 2 + n + 2;
                    self.line += self.b[self.i..end].iter().filter(|c| **c == b'\n').count();
                    self.i = end;
                    continue;
                }
                _ => break,
            }
            self.i += 1;
        }
    }
    fn lit(&mut self, w: &str, v: V) -> Result<V, (usize, String)> {
        if self.b[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(v)
        } else {
            self.err("bad literal")
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        let h = self.b.get(self.i..self.i + 4)?;
        let v = u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
        self.i += 4;
        Some(v)
    }
    fn string(&mut self) -> Result<String, (usize, String)> {
        self.i += 1;
        let mut out = vec![];
        loop {
            let Some(&c) = self.b.get(self.i) else { return self.err("unterminated string") };
            self.i += 1;
            match c {
                b'"' => return Ok(String::from_utf8_lossy(&out).into_owned()),
                b'\n' => return self.err("newline in string"),
                b'\\' => {
                    let Some(&e) = self.b.get(self.i) else { return self.err("bad escape") };
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'b' | b'f' => out.push(b' '),
                        b'u' => {
                            let c = self.hex4().map(|hi| {
                                if (0xD800..0xDC00).contains(&hi) && self.b[self.i..].starts_with(b"\\u") {
                                    let save = self.i;
                                    self.i += 2;
                                    match self.hex4() {
                                        Some(lo) if (0xDC00..0xE000).contains(&lo) => return 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00),
                                        _ => self.i = save,
                                    }
                                }
                                hi
                            });
                            let ch = c.and_then(char::from_u32).unwrap_or('\u{FFFD}');
                            out.extend_from_slice(ch.to_string().as_bytes());
                        }
                        other => out.push(other),
                    }
                }
                _ => out.push(c),
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<N, (usize, String)> {
        if depth > 64 {
            return self.err("nesting too deep");
        }
        self.ws();
        let line = self.line;
        let Some(&c) = self.b.get(self.i) else { return self.err("unexpected end") };
        let v = match c {
            b'{' => {
                self.i += 1;
                let mut o = vec![];
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                } else {
                    loop {
                        self.ws();
                        if self.b.get(self.i) == Some(&b'}') {
                            self.i += 1; // trailing comma
                            break;
                        }
                        if self.b.get(self.i) != Some(&b'"') {
                            return self.err("expected key");
                        }
                        let kline = self.line;
                        let k = self.string()?;
                        self.ws();
                        if self.b.get(self.i) != Some(&b':') {
                            return self.err("expected ':'");
                        }
                        self.i += 1;
                        let mut n = self.value(depth + 1)?;
                        n.line = kline; // report the key's line
                        o.push((k, n));
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b'}') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or '}'"),
                        }
                    }
                }
                V::Obj(o)
            }
            b'[' => {
                self.i += 1;
                let mut a = vec![];
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                } else {
                    loop {
                        self.ws();
                        if self.b.get(self.i) == Some(&b']') {
                            self.i += 1; // trailing comma
                            break;
                        }
                        a.push(self.value(depth + 1)?);
                        self.ws();
                        match self.b.get(self.i) {
                            Some(b',') => self.i += 1,
                            Some(b']') => {
                                self.i += 1;
                                break;
                            }
                            _ => return self.err("expected ',' or ']'"),
                        }
                    }
                }
                V::Arr(a)
            }
            b'"' => V::Str(self.string()?),
            b't' => self.lit("true", V::Bool(true))?,
            b'f' => self.lit("false", V::Bool(false))?,
            b'n' => self.lit("null", V::Null)?,
            b'-' | b'0'..=b'9' => {
                while matches!(self.b.get(self.i), Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')) {
                    self.i += 1;
                }
                V::Num
            }
            _ => return self.err("unexpected character"),
        };
        Ok(N { line, v })
    }
}
