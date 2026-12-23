use zeroize::Zeroizing;

struct Pattern {
    name: String,
    value: Zeroizing<Vec<u8>>,
    replacement: Vec<u8>,
}

pub struct Redactor {
    patterns: Vec<Pattern>,
    max_len: usize,
    buf: Vec<u8>,
}

impl Redactor {
    pub fn new(values: &[(String, String)]) -> Self {
        let mut patterns: Vec<Pattern> = values
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| Pattern {
                name: name.clone(),
                replacement: format!("[redacted:{name}]").into_bytes(),
                value: Zeroizing::new(value.as_bytes().to_vec()),
            })
            .collect();
        patterns.sort_by(|a, b| {
            b.value
                .len()
                .cmp(&a.value.len())
                .then_with(|| a.name.cmp(&b.name))
        });
        let max_len = patterns.first().map(|p| p.value.len()).unwrap_or(0);
        Self {
            patterns,
            max_len,
            buf: Vec::new(),
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.patterns.is_empty() {
            return chunk.to_vec();
        }
        self.buf.extend_from_slice(chunk);
        self.drain_stream(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.patterns.is_empty() {
            return Vec::new();
        }
        self.drain_stream(true)
    }

    fn drain_stream(&mut self, last: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.buf.len());
        loop {
            if !last && self.buf.len() < self.max_len {
                break;
            }
            if self.buf.is_empty() {
                break;
            }
            let matched = self
                .patterns
                .iter()
                .find(|p| self.buf.starts_with(&p.value[..]))
                .map(|p| (p.replacement.clone(), p.value.len()));
            match matched {
                Some((replacement, len)) => {
                    out.extend_from_slice(&replacement);
                    self.buf.drain(..len);
                }
                None => {
                    out.push(self.buf[0]);
                    self.buf.drain(..1);
                }
            }
        }
        out
    }
}
