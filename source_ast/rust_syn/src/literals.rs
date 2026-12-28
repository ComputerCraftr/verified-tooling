// SPDX-License-Identifier: BSD-3-Clause
//! Source-bound raw string facts from syn and nested macro token trees.
use proc_macro2::{Span, TokenStream, TokenTree};
use serde::Serialize;
use std::collections::BTreeMap;
use syn::visit::{self, Visit};
use syn::{Attribute, Lit, Macro, Meta};

#[derive(Serialize)]
struct Literal {
    start_byte: usize,
    end_byte: usize,
    kind: &'static str,
    content_bytes: usize,
    content_lines: usize,
    inside_tokens: bool,
}

#[derive(Serialize)]
pub(super) struct Report {
    schema: &'static str,
    source_path: String,
    source_sha256: String,
    source_bytes: usize,
    literals: Vec<Literal>,
}

struct Collector<'a> {
    source: &'a str,
    lines: Vec<usize>,
    found: BTreeMap<(usize, usize), Literal>,
    error: Option<String>,
}

impl Collector<'_> {
    fn literal(&mut self, lit: &Lit, span: Span, inside_tokens: bool) -> Result<(), String> {
        let (kind, value) = match lit {
            Lit::Str(v) => ("string", v.value().into_bytes()),
            Lit::ByteStr(v) => ("byte-string", v.value()),
            Lit::CStr(v) => ("c-string", v.value().to_bytes().to_vec()),
            _ => return Ok(()),
        };
        let start = crate::offset(self.source, &self.lines, span.start())?;
        let end = crate::offset(self.source, &self.lines, span.end())?;
        let spelling = self.source.get(start..end).ok_or("invalid literal span")?;
        let raw = match kind {
            "string" => spelling.starts_with('r'),
            "byte-string" => spelling.starts_with("br"),
            "c-string" => spelling.starts_with("cr"),
            _ => false,
        };
        if raw {
            let lines = if value.is_empty() {
                0
            } else {
                1 + value.iter().filter(|b| **b == b'\n').count()
            };
            if self
                .found
                .insert(
                    (start, end),
                    Literal {
                        start_byte: start,
                        end_byte: end,
                        kind,
                        content_bytes: value.len(),
                        content_lines: lines,
                        inside_tokens,
                    },
                )
                .is_some()
            {
                return Err("duplicate literal span".into());
            }
        }
        Ok(())
    }

    fn tokens(&mut self, tokens: TokenStream) {
        for token in tokens {
            match token {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Literal(literal) => {
                    if let Ok(lit) = syn::parse_str::<Lit>(&literal.to_string()) {
                        if let Err(error) = self.literal(&lit, literal.span(), true) {
                            self.error = Some(error);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Collector<'_> {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if let syn::Item::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_item(self, item);
        }
    }
    fn visit_expr(&mut self, item: &'ast syn::Expr) {
        if let syn::Expr::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_expr(self, item);
        }
    }
    fn visit_pat(&mut self, item: &'ast syn::Pat) {
        if let syn::Pat::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_pat(self, item);
        }
    }
    fn visit_type(&mut self, item: &'ast syn::Type) {
        if let syn::Type::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_type(self, item);
        }
    }
    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if let syn::ImplItem::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_impl_item(self, item);
        }
    }
    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if let syn::TraitItem::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_trait_item(self, item);
        }
    }
    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        if let syn::ForeignItem::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_foreign_item(self, item);
        }
    }
    fn visit_type_param_bound(&mut self, item: &'ast syn::TypeParamBound) {
        if let syn::TypeParamBound::Verbatim(tokens) = item {
            self.tokens(tokens.clone());
        } else {
            visit::visit_type_param_bound(self, item);
        }
    }
    fn visit_lit(&mut self, lit: &'ast Lit) {
        if let Err(error) = self.literal(lit, lit.span(), false) {
            self.error = Some(error);
        }
    }
    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.tokens(mac.tokens.clone());
    }
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if let Meta::List(list) = &attr.meta {
            self.tokens(list.tokens.clone());
        } else {
            visit::visit_attribute(self, attr);
        }
    }
}

pub(super) fn analyze(source: &str, path: &str) -> Result<Report, String> {
    let syntax = syn::parse_file(source).map_err(|error| format!("Rust parse failed: {error}"))?;
    let mut collector = Collector {
        source,
        lines: std::iter::once(0)
            .chain(source.match_indices('\n').map(|(i, _)| i + 1))
            .collect(),
        found: BTreeMap::new(),
        error: None,
    };
    collector.visit_file(&syntax);
    if let Some(error) = collector.error {
        return Err(error);
    }
    Ok(Report {
        schema: "rust-raw-literals-v1",
        source_path: path.into(),
        source_sha256: crate::digest_hex(source.as_bytes()),
        source_bytes: source.len(),
        literals: collector.found.into_values().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::analyze;

    #[test]
    fn nested_macro_raw_literals_are_distinct_from_comments() -> Result<(), String> {
        let source = r####"// r#\"ignored\"#
const A: &str = r#"first"#;
macro_rules! inner { () => { nested!([r##"second"##, br#"bytes"#]); }; }
const B: &str = "r#\"not raw\"#";
"####;
        let report = analyze(source, "src/a.rs")?;
        assert_eq!(report.literals.len(), 3);
        assert_eq!(report.literals[0].content_bytes, 5);
        assert!(!report.literals[0].inside_tokens);
        assert!(report.literals[1].inside_tokens);
        assert_eq!(report.literals[2].kind, "byte-string");
        Ok(())
    }
}
