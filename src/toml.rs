//! Minimal TOML parser for Codex's `config.toml`. It builds the same tree as the JSON parser, so the same checks run on both.
use crate::json::{N, V};

type R<T> = Result<T, (usize, String)>;

/// The file is hostile input: deep nesting would overflow the stack, and huge tables make each lookup slow.
const DEPTH: usize = 64;
const MEMBERS: usize = 2000;

struct P<'a> {
    b: &'a [u8],
    i: usize,
    line: usize,
}

pub fn parse(s: &str) -> R<N> {
    let mut p = P { b: s.trim_start_matches('\u{FEFF}').as_bytes(), i: 0, line: 1 };
    let mut root = N { line: 1, v: V::Obj(vec![]) };
    let mut at: Vec<String> = vec![];
    loop {
        p.skip(true);
        let line = p.line;
        if p.i >= p.b.len() {
            return Ok(root);
        }
        if p.eat(b'[') {
            let list = p.eat(b'[');
            at = p.key()?;
            if !p.eat(b']') || list && !p.eat(b']') {
                return p.err("expected ']'");
            }
            if list {
                let (last, up) = at.split_last().unwrap();
                match &mut child(table(&mut root, up, line)?, last, line, V::Arr(vec![]))?.v {
                    V::Arr(a) => a.push(N { line, v: V::Obj(vec![]) }),
                    _ => return p.err("not an array of tables"),
                }
            } else {
                table(&mut root, &at, line)?;
            }
        } else {
            let t = table(&mut root, &at, line)?;
            p.pair(t, 0)?;
        }
        p.skip(false);
        if !matches!(p.b.get(p.i), None | Some(b'\n')) {
            return p.err("expected end of line");
        }
    }
}

/// The member `k` of a table, added as `new` when it is missing.
fn child<'a>(t: &'a mut N, k: &str, line: usize, new: V) -> R<&'a mut N> {
    let V::Obj(o) = &mut t.v else { return Err((line, format!("`{}` is not in a table", k.escape_debug()))) };
    let i = match o.iter().rposition(|(x, _)| x == k) {
        Some(i) => i,
        None if o.len() >= MEMBERS => return Err((line, "too many keys in one table".into())),
        None => {
            o.push((k.into(), N { line, v: new }));
            o.len() - 1
        }
    };
    Ok(&mut o[i].1)
}

/// The table at `path`; a list of tables on the way means its last one.
fn table<'a>(mut t: &'a mut N, path: &[String], line: usize) -> R<&'a mut N> {
    for k in path {
        let n = child(t, k, line, V::Obj(vec![]))?;
        t = if n.arr().is_empty() { n } else if let V::Arr(a) = &mut n.v { a.last_mut().unwrap() } else { unreachable!() };
    }
    Ok(t)
}

impl P<'_> {
    fn err<T>(&self, m: &str) -> R<T> {
        Err((self.line, m.into()))
    }
    fn eat(&mut self, c: u8) -> bool {
        let hit = self.b.get(self.i) == Some(&c);
        self.i += hit as usize;
        hit
    }
    /// Skips spaces and comments, and line ends too if `lines`.
    fn skip(&mut self, lines: bool) {
        while let Some(&c) = self.b.get(self.i) {
            match c {
                b' ' | b'\t' | b'\r' => {}
                b'\n' if lines => self.line += 1,
                b'#' => {
                    while self.b.get(self.i).is_some_and(|c| *c != b'\n') {
                        self.i += 1;
                    }
                    continue;
                }
                _ => return,
            }
            self.i += 1;
        }
    }
    /// `a.b."c d"`
    fn key(&mut self) -> R<Vec<String>> {
        let mut path = vec![];
        loop {
            self.skip(false);
            let start = self.i;
            path.push(match self.b.get(self.i) {
                Some(b'"' | b'\'') => self.string(false)?,
                _ => {
                    while self.b.get(self.i).is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')) {
                        self.i += 1;
                    }
                    if start == self.i {
                        return self.err("expected a key");
                    }
                    String::from_utf8_lossy(&self.b[start..self.i]).into_owned()
                }
            });
            self.skip(false);
            if !self.eat(b'.') {
                return Ok(path);
            }
            if path.len() >= DEPTH {
                return self.err("nesting too deep");
            }
        }
    }
    /// `key = value`, stored in `t`.
    fn pair(&mut self, t: &mut N, depth: usize) -> R<()> {
        let line = self.line;
        let path = self.key()?;
        if !self.eat(b'=') {
            return self.err("expected '='");
        }
        let v = self.value(depth + 1)?;
        let (last, up) = path.split_last().unwrap();
        match &mut table(t, up, line)?.v {
            V::Obj(o) => o.push((last.clone(), N { line, v })),
            _ => return self.err("not a table"),
        }
        Ok(())
    }
    fn value(&mut self, depth: usize) -> R<V> {
        if depth > DEPTH {
            return self.err("nesting too deep");
        }
        self.skip(false);
        Ok(match self.b.get(self.i) {
            Some(b'"' | b'\'') => V::Str(self.string(true)?),
            Some(b'[') => {
                self.i += 1;
                let mut a = vec![];
                loop {
                    self.skip(true);
                    if self.eat(b']') {
                        break V::Arr(a);
                    }
                    a.push(N { line: self.line, v: self.value(depth + 1)? });
                    self.skip(true);
                    if !self.eat(b',') && self.b.get(self.i) != Some(&b']') {
                        return self.err("expected ',' or ']'");
                    }
                }
            }
            Some(b'{') => {
                self.i += 1;
                let mut t = N { line: self.line, v: V::Obj(vec![]) };
                loop {
                    self.skip(true);
                    if self.eat(b'}') {
                        break t.v;
                    }
                    self.pair(&mut t, depth)?;
                    self.skip(true);
                    if !self.eat(b',') && self.b.get(self.i) != Some(&b'}') {
                        return self.err("expected ',' or '}'");
                    }
                }
            }
            _ => {
                let start = self.i;
                while self.b.get(self.i).is_some_and(|c| !matches!(c, b',' | b']' | b'}' | b'#' | b'\n')) {
                    self.i += 1;
                }
                match self.b[start..self.i].trim_ascii() {
                    b"" => return self.err("expected a value"),
                    b"true" => V::Bool(true),
                    b"false" => V::Bool(false),
                    _ => V::Num, // a number or a date
                }
            }
        })
    }
    fn string(&mut self, multi: bool) -> R<String> {
        let q = self.b[self.i];
        let multi = multi && self.b[self.i..].starts_with(&[q; 3]);
        self.i += if multi { 3 } else { 1 };
        if multi {
            let _ = self.b[self.i..].starts_with(b"\r\n") && self.eat(b'\r');
            self.line += self.eat(b'\n') as usize;
        }
        let mut out = vec![];
        loop {
            let Some(&c) = self.b.get(self.i) else { return self.err("unterminated string") };
            // `""""` ends a string whose last character is a quote
            if c == q && (!multi || self.b[self.i..].starts_with(&[q; 3]) && self.b.get(self.i + 3) != Some(&q)) {
                self.i += if multi { 3 } else { 1 };
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
            self.i += 1;
            match c {
                b'\n' if !multi => return self.err("newline in string"),
                b'\n' => self.line += 1,
                b'\\' if q == b'"' => {
                    self.escape(multi, &mut out)?;
                    continue;
                }
                _ => {}
            }
            out.push(c);
        }
    }
    fn escape(&mut self, multi: bool, out: &mut Vec<u8>) -> R<()> {
        let Some(&e) = self.b.get(self.i) else { return self.err("bad escape") };
        self.i += 1;
        let digits = match e {
            b'x' => 2,
            b'u' => 4,
            b'U' => 8,
            // a backslash at the end of a line joins it with the next text
            b' ' | b'\t' | b'\r' | b'\n' if multi => {
                self.i -= 1;
                while let Some(c) = self.b.get(self.i).filter(|c| c.is_ascii_whitespace()) {
                    self.line += (*c == b'\n') as usize;
                    self.i += 1;
                }
                return Ok(());
            }
            _ => {
                out.push(match e {
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'r' => b'\r',
                    b'b' => 8,
                    b'f' => 12,
                    b'e' => 27,
                    b'"' | b'\\' => e,
                    _ => return self.err("bad escape"),
                });
                return Ok(());
            }
        };
        let c = self.b.get(self.i..self.i + digits).filter(|h| h.iter().all(u8::is_ascii_hexdigit)).and_then(|h| char::from_u32(u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?));
        let Some(c) = c else { return self.err("bad escape") };
        self.i += digits;
        out.extend_from_slice(c.to_string().as_bytes());
        Ok(())
    }
}
