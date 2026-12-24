//! Lorem ipsum placeholder text: words, sentences, paragraphs, or an exact
//! number of characters for testing field limits. Pure logic.

use serde::{Deserialize, Serialize};

/// The classic opening sentence.
pub const OPENING: &str = "Lorem ipsum dolor sit amet, consectetur adipiscing elit.";

/// Latin words used to build the text (from the traditional lorem ipsum passage).
const WORDS: &[&str] = &[
    "lorem",
    "ipsum",
    "dolor",
    "sit",
    "amet",
    "consectetur",
    "adipiscing",
    "elit",
    "sed",
    "do",
    "eiusmod",
    "tempor",
    "incididunt",
    "ut",
    "labore",
    "et",
    "dolore",
    "magna",
    "aliqua",
    "enim",
    "ad",
    "minim",
    "veniam",
    "quis",
    "nostrud",
    "exercitation",
    "ullamco",
    "laboris",
    "nisi",
    "aliquip",
    "ex",
    "ea",
    "commodo",
    "consequat",
    "duis",
    "aute",
    "irure",
    "in",
    "reprehenderit",
    "voluptate",
    "velit",
    "esse",
    "cillum",
    "eu",
    "fugiat",
    "nulla",
    "pariatur",
    "excepteur",
    "sint",
    "occaecat",
    "cupidatat",
    "non",
    "proident",
    "sunt",
    "culpa",
    "qui",
    "officia",
    "deserunt",
    "mollit",
    "anim",
    "id",
    "est",
    "laborum",
    "perspiciatis",
    "unde",
    "omnis",
    "iste",
    "natus",
    "error",
    "voluptatem",
    "accusantium",
    "doloremque",
    "laudantium",
    "totam",
    "rem",
    "aperiam",
    "eaque",
    "ipsa",
    "quae",
    "ab",
    "illo",
    "inventore",
    "veritatis",
    "quasi",
    "architecto",
    "beatae",
    "vitae",
    "dicta",
    "explicabo",
    "nemo",
    "ipsam",
    "quia",
    "voluptas",
    "aspernatur",
    "aut",
    "odit",
    "fugit",
    "consequuntur",
    "magni",
    "dolores",
    "eos",
    "ratione",
    "sequi",
    "nesciunt",
    "neque",
    "porro",
    "quisquam",
    "dolorem",
    "adipisci",
    "numquam",
    "eius",
    "modi",
    "tempora",
    "incidunt",
    "magnam",
    "quaerat",
    "minima",
    "nostrum",
    "exercitationem",
    "ullam",
    "corporis",
    "suscipit",
    "laboriosam",
    "aliquid",
    "commodi",
    "consequatur",
    "autem",
    "vel",
    "eum",
    "iure",
    "quam",
    "nihil",
    "molestiae",
    "illum",
    "fugiat",
    "quo",
    "at",
    "vero",
    "accusamus",
    "iusto",
    "odio",
    "dignissimos",
    "ducimus",
    "blanditiis",
    "praesentium",
    "deleniti",
    "atque",
    "corrupti",
    "quos",
    "quas",
    "molestias",
    "excepturi",
    "occaecati",
    "cupiditate",
    "provident",
    "similique",
    "mollitia",
    "animi",
    "harum",
    "quidem",
    "rerum",
    "facilis",
    "expedita",
    "distinctio",
    "nam",
    "libero",
    "tempore",
    "cum",
    "soluta",
    "nobis",
    "eligendi",
    "optio",
    "cumque",
    "impedit",
    "minus",
    "maxime",
    "placeat",
    "facere",
    "possimus",
    "assumenda",
    "repellendus",
    "temporibus",
    "quibusdam",
    "officiis",
    "debitis",
    "saepe",
    "eveniet",
    "voluptates",
    "repudiandae",
    "recusandae",
    "itaque",
    "earum",
    "hic",
    "tenetur",
    "sapiente",
    "delectus",
    "reiciendis",
    "voluptatibus",
    "maiores",
    "alias",
    "perferendis",
    "doloribus",
    "asperiores",
    "repellat",
];

/// What to count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Unit {
    Words,
    Sentences,
    #[default]
    Paragraphs,
    /// Exactly this many characters, for field-length tests.
    Characters,
}

/// A request for placeholder text.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LoremRequest {
    pub unit: Unit,
    pub count: u32,
    /// Start with "Lorem ipsum dolor sit amet".
    pub start_with_lorem: bool,
    /// Wrap paragraphs in `<p>` tags (not for characters).
    pub html: bool,
    /// Seed for repeatable output. Random when absent.
    pub seed: Option<u64>,
}

/// The generated text.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LoremResult {
    pub text: String,
    pub words: usize,
    pub characters: usize,
}

/// Errors for bad requests.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LoremError {
    #[error("Enter a count of 1 or more.")]
    Zero,
    #[error("At most {max} {unit} at a time.")]
    TooMany { max: u32, unit: &'static str },
}

/// The most of each unit one request may ask for.
pub fn limit(unit: Unit) -> (u32, &'static str) {
    match unit {
        Unit::Words => (100_000, "words"),
        Unit::Sentences => (10_000, "sentences"),
        Unit::Paragraphs => (1_000, "paragraphs"),
        Unit::Characters => (1_000_000, "characters"),
    }
}

/// Small seeded generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn new(seed: Option<u64>) -> Self {
        let s = seed.unwrap_or_else(|| {
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            t ^ (std::process::id() as u64).rotate_left(32)
        });
        Self(s)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `lo..=hi`.
    fn range(&mut self, lo: usize, hi: usize) -> usize {
        lo + (self.next_u64() % (hi - lo + 1) as u64) as usize
    }

    fn word(&mut self) -> &'static str {
        WORDS[self.range(0, WORDS.len() - 1)]
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// One sentence of 5 to 15 words, sometimes with a comma.
fn sentence(rng: &mut Rng) -> String {
    let n = rng.range(5, 15);
    let comma = if n > 7 && rng.range(0, 1) == 1 {
        rng.range(3, n - 3)
    } else {
        usize::MAX
    };
    let mut out = String::new();
    for i in 0..n {
        let w = rng.word();
        if i == 0 {
            out.push_str(&capitalize(w));
        } else {
            out.push(' ');
            out.push_str(w);
        }
        if i == comma {
            out.push(',');
        }
    }
    out.push('.');
    out
}

/// `n` sentences, the first being the classic opening when asked.
fn sentences(rng: &mut Rng, n: usize, lorem_first: bool) -> Vec<String> {
    (0..n)
        .map(|i| {
            if i == 0 && lorem_first {
                OPENING.to_string()
            } else {
                sentence(rng)
            }
        })
        .collect()
}

fn wrap(paragraphs: Vec<String>, html: bool) -> String {
    if html {
        paragraphs
            .iter()
            .map(|p| format!("<p>{p}</p>"))
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        paragraphs.join("\n\n")
    }
}

/// Generate placeholder text.
pub fn generate(req: &LoremRequest) -> Result<LoremResult, LoremError> {
    if req.count == 0 {
        return Err(LoremError::Zero);
    }
    let (max, unit) = limit(req.unit);
    if req.count > max {
        return Err(LoremError::TooMany { max, unit });
    }
    let n = req.count as usize;
    let mut rng = Rng::new(req.seed);
    let text = match req.unit {
        Unit::Words => {
            let opening = ["lorem", "ipsum", "dolor", "sit", "amet"];
            let words: Vec<&str> = (0..n)
                .map(|i| {
                    if req.start_with_lorem && i < opening.len() {
                        opening[i]
                    } else {
                        rng.word()
                    }
                })
                .collect();
            let body = format!("{}.", capitalize(&words.join(" ")));
            wrap(vec![body], req.html)
        }
        Unit::Sentences => wrap(
            vec![sentences(&mut rng, n, req.start_with_lorem).join(" ")],
            req.html,
        ),
        Unit::Paragraphs => {
            let paras: Vec<String> = (0..n)
                .map(|i| {
                    let k = rng.range(4, 7);
                    sentences(&mut rng, k, i == 0 && req.start_with_lorem).join(" ")
                })
                .collect();
            wrap(paras, req.html)
        }
        Unit::Characters => {
            let mut s = if req.start_with_lorem {
                OPENING.to_string()
            } else {
                sentence(&mut rng)
            };
            while s.len() < n {
                s.push(' ');
                s.push_str(&sentence(&mut rng));
            }
            // ASCII only, so byte length is character count.
            s.truncate(n);
            if s.ends_with(". ") {
                // Cut right after a sentence: lengthen its last word instead.
                s.truncate(n - 2);
                s.push_str("s.");
            } else if s.ends_with(' ') {
                s.pop();
                s.push('.');
            }
            s
        }
    };
    let words = text.split_whitespace().count();
    let characters = text.chars().count();
    Ok(LoremResult {
        text,
        words,
        characters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(unit: Unit, count: u32, lorem: bool, html: bool) -> LoremResult {
        generate(&LoremRequest {
            unit,
            count,
            start_with_lorem: lorem,
            html,
            seed: Some(42),
        })
        .unwrap()
    }

    #[test]
    fn words_are_exact_and_start_with_lorem() {
        let r = make(Unit::Words, 12, true, false);
        assert_eq!(r.words, 12);
        assert!(r.text.starts_with("Lorem ipsum dolor sit amet "));
        assert!(r.text.ends_with('.'));
        assert_eq!(make(Unit::Words, 2, true, false).text, "Lorem ipsum.");
    }

    #[test]
    fn sentences_and_paragraphs_count() {
        let r = make(Unit::Sentences, 5, true, false);
        assert!(r.text.starts_with(OPENING));
        assert_eq!(r.text.matches('.').count(), 5);
        let r = make(Unit::Paragraphs, 3, false, false);
        assert_eq!(r.text.split("\n\n").count(), 3);
        assert!(!r.text.starts_with("Lorem ipsum dolor"));
        let r = make(Unit::Paragraphs, 3, true, true);
        assert_eq!(r.text.lines().count(), 3);
        assert!(
            r.text
                .lines()
                .all(|l| l.starts_with("<p>") && l.ends_with("</p>"))
        );
        assert!(r.text.starts_with("<p>Lorem ipsum dolor sit amet"));
    }

    #[test]
    fn characters_are_exact() {
        for n in [1u32, 5, 6, 57, 58, 255, 4000] {
            let r = make(Unit::Characters, n, true, true);
            assert_eq!(r.characters, n as usize, "n={n}");
            assert!(!r.text.ends_with(' '));
            assert!(!r.text.contains("<p>"));
        }
        assert_eq!(make(Unit::Characters, 11, true, false).text, "Lorem ipsum");
        assert_eq!(make(Unit::Characters, 6, true, false).text, "Lorem.");
        assert!(
            make(Unit::Characters, 57, true, false)
                .text
                .ends_with("elits.")
        );
    }

    #[test]
    fn seeded_output_repeats() {
        let a = make(Unit::Paragraphs, 4, false, false);
        let b = make(Unit::Paragraphs, 4, false, false);
        assert_eq!(a.text, b.text);
        let c = generate(&LoremRequest {
            unit: Unit::Paragraphs,
            count: 4,
            seed: Some(43),
            ..Default::default()
        })
        .unwrap();
        assert_ne!(a.text, c.text);
    }

    #[test]
    fn rejects_zero_and_too_many() {
        let mut r = LoremRequest {
            unit: Unit::Words,
            count: 0,
            ..Default::default()
        };
        assert_eq!(generate(&r).unwrap_err(), LoremError::Zero);
        r.count = 100_001;
        assert_eq!(
            generate(&r).unwrap_err().to_string(),
            "At most 100000 words at a time."
        );
        r.unit = Unit::Paragraphs;
        r.count = 1_000;
        assert!(generate(&r).is_ok());
    }

    #[test]
    fn sentences_are_capitalized_and_end_with_a_period() {
        let mut rng = Rng::new(Some(1));
        for _ in 0..200 {
            let s = sentence(&mut rng);
            assert!(s.chars().next().unwrap().is_uppercase());
            assert!(s.ends_with('.') && !s.ends_with(",."));
            let n = s.split_whitespace().count();
            assert!((5..=15).contains(&n));
        }
    }
}
