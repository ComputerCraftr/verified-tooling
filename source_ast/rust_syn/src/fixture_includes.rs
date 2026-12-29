// SPDX-License-Identifier: BSD-3-Clause
//! Syntactic literal includes and minimal full-program detection.
use serde::Serialize;
use syn::parse::{Parse, ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Expr, LitStr, Macro, Pat, Token};

#[derive(Serialize)]
pub(super) struct Report {
    schema: &'static str,
    source_path: String,
    source_sha256: String,
    source_bytes: usize,
    includes: Vec<String>,
}

struct MatchesInput {
    expression: Expr,
    guard: Option<Expr>,
}

impl Parse for MatchesInput {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let expression = input.parse()?;
        input.parse::<Token![,]>()?;
        let _pattern = Pat::parse_multi_with_leading_vert(input)?;
        let guard = if input.peek(Token![if]) {
            input.parse::<Token![if]>()?;
            Some(input.parse()?)
        } else {
            None
        };
        if input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
        }
        if !input.is_empty() {
            return Err(input.error("unexpected matches! input"));
        }
        Ok(Self { expression, guard })
    }
}

#[derive(Default)]
struct Includes {
    paths: Vec<String>,
    depth: usize,
    excessive_depth: bool,
}

impl<'ast> Visit<'ast> for Includes {
    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac.path.is_ident("include_str") {
            if let Ok(value) = syn::parse2::<LitStr>(mac.tokens.clone()) {
                self.paths.push(value.value());
            }
        } else if [
            "concat",
            "matches",
            "assert",
            "assert_eq",
            "assert_ne",
            "debug_assert",
            "debug_assert_eq",
            "debug_assert_ne",
            "format",
            "format_args",
            "print",
            "println",
            "eprint",
            "eprintln",
            "vec",
        ]
        .iter()
        .any(|name| mac.path.is_ident(name))
        {
            if self.depth >= 32 {
                self.excessive_depth = true;
                return;
            }
            self.depth += 1;
            if mac.path.is_ident("matches") {
                if let Ok(input) = syn::parse2::<MatchesInput>(mac.tokens.clone()) {
                    visit::visit_expr(self, &input.expression);
                    if let Some(guard) = input.guard {
                        visit::visit_expr(self, &guard);
                    }
                }
            } else {
                let parser = Punctuated::<Expr, Token![,]>::parse_terminated;
                if let Ok(expressions) = parser.parse2(mac.tokens.clone()) {
                    for expr in &expressions {
                        visit::visit_expr(self, expr);
                    }
                }
            }
            self.depth -= 1;
        }
    }
}

pub(super) fn analyze(source: &str, path: &str) -> Result<Report, String> {
    let syntax = syn::parse_file(source).map_err(|error| format!("Rust parse failed: {error}"))?;
    let mut includes = Includes::default();
    includes.visit_file(&syntax);
    if includes.excessive_depth {
        return Err("fixture macro nesting exceeds limit".into());
    }
    includes.paths.sort();
    includes.paths.dedup();
    Ok(Report {
        schema: "rust-fixture-includes-v1",
        source_path: path.into(),
        source_sha256: crate::digest_hex(source.as_bytes()),
        source_bytes: source.len(),
        includes: includes.paths,
    })
}

#[derive(Serialize)]
pub(super) struct Shape {
    schema: &'static str,
    source_path: String,
    source_sha256: String,
    source_bytes: usize,
    parseable: bool,
    top_level_main: bool,
}

pub(super) fn shape(source: &str, path: &str) -> Shape {
    let syntax = syn::parse_file(source);
    let top_level_main = syntax.as_ref().is_ok_and(|file| {
        file.items
            .iter()
            .any(|item| matches!(item, syn::Item::Fn(function) if function.sig.ident == "main"))
    });
    Shape {
        schema: "rust-fixture-shape-v1",
        source_path: path.into(),
        source_sha256: crate::digest_hex(source.as_bytes()),
        source_bytes: source.len(),
        parseable: syntax.is_ok(),
        top_level_main,
    }
}

#[cfg(test)]
mod tests {
    use super::{analyze, shape};

    #[test]
    fn finds_literal_and_concat_but_not_comments_or_macro_definitions() -> Result<(), String> {
        let input = r#"// include_str!("bad.rs.fixture")
            const A: &str = include_str!("fixtures/a.rs.fixture");
            const B: &str = concat!(include_str!("fixtures/b.thy.fixture"), "extra");
            fn test() {
                assert_eq!(include_str!("fixtures/c.rs.fixture"), "x");
                assert!(matches!(call(include_str!("fixtures/d.rs.fixture")), Err(reason) if reason == "bad"));
            }
            macro_rules! ignored { () => { include_str!("bad.rs.fixture") } }
        "#;
        let result = analyze(input, "src/x.rs")?;
        assert_eq!(
            result.includes,
            [
                "fixtures/a.rs.fixture",
                "fixtures/b.thy.fixture",
                "fixtures/c.rs.fixture",
                "fixtures/d.rs.fixture"
            ]
        );
        assert!(shape("fn main() {}", "x.rs.fixture").top_level_main);
        assert!(!shape("fn fragment() {}", "x.rs.fixture").top_level_main);
        assert!(!shape("fn broken(", "x.rs.fixture").parseable);
        Ok(())
    }
}
