// SPDX-License-Identifier: BSD-3-Clause
//! Syntactic test evidence; not a proof of execution or semantic reachability.
use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use serde::Serialize;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprIf, Item, ItemFn, Lit, Macro};

#[derive(Serialize)]
struct CallableFact {
    name: String,
    start_byte: usize,
    end_byte: usize,
    is_test: bool,
    attributes: Vec<String>,
    ignored: bool,
    negative_control: bool,
    identifiers: Vec<String>,
    macro_identifiers: Vec<String>,
    macros: Vec<String>,
    diagnostics: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct Report {
    schema: &'static str,
    source_path: String,
    source_sha256: String,
    source_bytes: usize,
    callables: Vec<CallableFact>,
    diagnostics: Vec<String>,
}

#[derive(Default)]
struct BodyFacts<'a> {
    nested: BTreeMap<String, &'a ItemFn>,
    scheduled: BTreeSet<String>,
    pending: Vec<&'a ItemFn>,
    shadowed: BTreeSet<String>,
    identifiers: BTreeSet<String>,
    macro_identifiers: BTreeSet<String>,
    macros: BTreeSet<String>,
    diagnostics: BTreeSet<String>,
}

impl BodyFacts<'_> {
    fn tokens(&mut self, stream: TokenStream) {
        let mut pending = vec![(stream, 0_usize)];
        while let Some((stream, depth)) = pending.pop() {
            if depth > 64 {
                self.diagnostics.insert("macro-token-depth-exceeded".into());
                continue;
            }
            for token in stream {
                match token {
                    TokenTree::Ident(id) => {
                        self.macro_identifiers.insert(id.to_string());
                    }
                    TokenTree::Group(group) => pending.push((group.stream(), depth + 1)),
                    TokenTree::Punct(_) | TokenTree::Literal(_) => (),
                }
            }
        }
    }
}

impl<'ast> Visit<'ast> for BodyFacts<'ast> {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.identifiers.insert(ident.to_string());
    }
    fn visit_item(&mut self, item: &'ast Item) {
        // Only immediate, unambiguous local functions are eligible for the
        // separately checked direct-call path.
        if let Item::Fn(function) = item {
            let name = function.sig.ident.to_string();
            if !self
                .nested
                .get(&name)
                .is_some_and(|f| std::ptr::eq(*f, function))
            {
                self.diagnostics
                    .insert(format!("nested-declaration-unresolved:{name}"));
            }
        } else {
            self.diagnostics
                .insert("nested-declaration-unresolved".into());
        }
    }
    fn visit_expr_return(&mut self, expr: &'ast syn::ExprReturn) {
        self.diagnostics.insert("control-flow-unresolved".into());
        visit::visit_expr_return(self, expr);
    }
    fn visit_expr_match(&mut self, expr: &'ast syn::ExprMatch) {
        self.diagnostics
            .insert("conditional-branch-unresolved".into());
        visit::visit_expr_match(self, expr);
    }
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {
        self.diagnostics.insert("deferred-closure".into());
    }
    fn visit_expr_if(&mut self, expr: &'ast ExprIf) {
        if matches!(expr.cond.as_ref(), Expr::Lit(value) if matches!(&value.lit, Lit::Bool(value) if !value.value))
        {
            self.visit_expr(&expr.cond);
            if let Some((_, alternate)) = &expr.else_branch {
                self.visit_expr(alternate);
            }
        } else {
            self.diagnostics
                .insert("conditional-branch-unresolved".into());
            visit::visit_expr_if(self, expr);
        }
    }
    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        if matches!(expr.cond.as_ref(), Expr::Lit(value) if matches!(&value.lit, Lit::Bool(value) if !value.value))
        {
            self.visit_expr(&expr.cond);
        } else {
            self.diagnostics
                .insert("loop-reachability-unresolved".into());
            visit::visit_expr_while(self, expr);
        }
    }
    fn visit_expr_call(&mut self, expr: &'ast syn::ExprCall) {
        visit::visit_expr_call(self, expr);
        let Expr::Path(path) = expr.func.as_ref() else {
            return;
        };
        let Some(id) = path.path.get_ident() else {
            return;
        };
        let name = id.to_string();
        let Some(function) = self.nested.get(&name).copied() else {
            return;
        };
        if self.shadowed.contains(&name) {
            self.diagnostics
                .insert(format!("nested-call-shadowed:{name}"));
        } else if !self.scheduled.insert(name.clone()) {
            // Repeated calls may be recursive or simply share a helper. We do
            // not assert which; the body has already been queued or visited.
            self.diagnostics
                .insert(format!("nested-call-revisited:{name}"));
        } else {
            self.pending.push(function);
        }
    }
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("cfg") || attr.path().is_ident("cfg_attr") {
            self.diagnostics.insert("conditional-body-attribute".into());
        }
    }
    fn visit_macro(&mut self, mac: &'ast Macro) {
        let name = mac
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        self.macros.insert(name);
        self.tokens(mac.tokens.clone());
        self.diagnostics.insert("macro-expansion-unresolved".into());
    }
}

fn attributes(attrs: &[Attribute]) -> (bool, Vec<String>, Vec<String>) {
    let mut test = false;
    let mut found = BTreeSet::new();
    let mut diagnostics = BTreeSet::new();
    for attr in attrs {
        let path = &attr.path();
        let name = path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        match name.as_str() {
            "test" if matches!(attr.meta, syn::Meta::Path(_)) => {
                test = true;
                found.insert(name);
            }
            "ignore" | "should_panic" => {
                found.insert(attr.meta.to_token_stream().to_string());
            }
            "cfg" | "cfg_attr" => {
                diagnostics.insert(format!("conditional-attribute:{name}"));
            }
            "doc" | "allow" | "warn" | "deny" | "forbid" => (),
            _ => {
                diagnostics.insert(format!("unsupported-attribute:{name}"));
            }
        }
    }
    (
        test,
        found.into_iter().collect(),
        diagnostics.into_iter().collect(),
    )
}

fn walk(
    items: &[Item],
    prefix: &str,
    inherited: &[String],
    source: &str,
    lines: &[usize],
    callables: &mut Vec<CallableFact>,
    diagnostics: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut pending = items
        .iter()
        .rev()
        .map(|item| (item, prefix.to_string(), inherited.to_vec()))
        .collect::<Vec<_>>();
    while let Some((item, prefix, inherited)) = pending.pop() {
        match item {
            Item::Fn(function) => function_fact(
                function,
                &prefix,
                &inherited,
                source,
                lines,
                callables,
                diagnostics,
            )?,
            Item::Mod(module) => {
                let name = format!("{prefix}{}::", module.ident);
                let (_, _, mut attrs) = attributes(&module.attrs);
                attrs.extend_from_slice(&inherited);
                if let Some((_, children)) = &module.content {
                    pending.extend(
                        children
                            .iter()
                            .rev()
                            .map(|child| (child, name.clone(), attrs.clone())),
                    );
                } else {
                    diagnostics.insert(format!("{name}external-module-unresolved"));
                }
            }
            Item::Impl(imp) => {
                let (_, _, mut context) = attributes(&imp.attrs);
                context.extend_from_slice(&inherited);
                context.push("method-dispatch-unresolved".into());
                for item in &imp.items {
                    if let syn::ImplItem::Fn(method) = item {
                        record_callable(
                            &method.sig,
                            &method.attrs,
                            &method.block,
                            &prefix,
                            &context,
                            (source, lines),
                            (callables, diagnostics),
                        )?;
                    }
                }
            }
            Item::Trait(_) => {
                diagnostics.insert(format!("{prefix}trait-callables-unresolved"));
            }
            Item::Macro(_) => {
                diagnostics.insert(format!("{prefix}item-macro-expansion-unresolved"));
            }
            _ => (),
        }
    }
    Ok(())
}

#[derive(Default)]
struct Bindings(BTreeSet<String>);
impl<'ast> Visit<'ast> for Bindings {
    fn visit_item(&mut self, _: &'ast Item) {}
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
    fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
        self.0.insert(pat.ident.to_string());
        visit::visit_pat_ident(self, pat);
    }
}

fn function_fact(
    f: &ItemFn,
    prefix: &str,
    inherited: &[String],
    source: &str,
    lines: &[usize],
    callables: &mut Vec<CallableFact>,
    diagnostics: &mut BTreeSet<String>,
) -> Result<(), String> {
    record_callable(
        &f.sig,
        &f.attrs,
        &f.block,
        prefix,
        inherited,
        (source, lines),
        (callables, diagnostics),
    )
}

fn record_callable(
    sig: &syn::Signature,
    attrs: &[Attribute],
    block: &syn::Block,
    prefix: &str,
    inherited: &[String],
    origin: (&str, &[usize]),
    output: (&mut Vec<CallableFact>, &mut BTreeSet<String>),
) -> Result<(), String> {
    let (source, lines) = origin;
    let (callables, diagnostics) = output;
    let name = format!("{prefix}{}", sig.ident);
    let (declared_test, callable_attributes, mut ambiguities) = attributes(attrs);
    let test = declared_test && !inherited.iter().any(|x| x == "method-dispatch-unresolved");
    if !test {
        if attrs.iter().any(|a| a.path().is_ident("should_panic")) {
            diagnostics.insert(format!("{name}:should-panic-on-non-test"));
        }
        for reason in &ambiguities {
            diagnostics.insert(format!("{name}:{reason}"));
        }
    }
    ambiguities.extend(inherited.iter().cloned());
    let mut body = BodyFacts::default();
    for statement in &block.stmts {
        if let syn::Stmt::Item(Item::Fn(nested)) = statement {
            let name = nested.sig.ident.to_string();
            if body.nested.insert(name.clone(), nested).is_some() {
                body.shadowed.insert(name.clone());
                body.diagnostics.insert(format!("nested-duplicate:{name}"));
            }
        }
    }
    let mut bindings = Bindings::default();
    bindings.visit_block(block);
    body.shadowed.extend(bindings.0);
    body.visit_block(block);
    while let Some(function) = body.pending.pop() {
        let (_, _, attrs) = attributes(&function.attrs);
        body.diagnostics.extend(attrs);
        body.visit_block(&function.block);
    }
    ambiguities.extend(body.diagnostics);
    ambiguities.sort();
    ambiguities.dedup();
    callables.push(CallableFact {
        name,
        start_byte: crate::offset(source, lines, sig.span().start())?,
        end_byte: crate::offset(source, lines, block.span().end())?,
        is_test: test,
        ignored: attrs.iter().any(|a| a.path().is_ident("ignore")),
        negative_control: attrs.iter().any(|a| a.path().is_ident("should_panic")),
        attributes: callable_attributes,
        identifiers: body.identifiers.into_iter().collect(),
        macro_identifiers: body.macro_identifiers.into_iter().collect(),
        macros: body.macros.into_iter().collect(),
        diagnostics: ambiguities,
    });
    Ok(())
}

#[derive(Default)]
struct Misplaced(BTreeSet<String>);
impl<'ast> Visit<'ast> for Misplaced {
    fn visit_item_fn(&mut self, f: &'ast ItemFn) {
        if f.attrs.iter().any(|a| a.path().is_ident("should_panic"))
            && !f.attrs.iter().any(|a| a.path().is_ident("test"))
        {
            self.0
                .insert(format!("{}:should-panic-on-non-test", f.sig.ident));
        }
        visit::visit_item_fn(self, f);
    }
    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        if f.attrs.iter().any(|a| a.path().is_ident("test")) {
            self.0
                .insert(format!("{}:test-on-unsupported-method", f.sig.ident));
        }
        if f.attrs.iter().any(|a| a.path().is_ident("should_panic")) {
            self.0.insert(format!(
                "{}:should-panic-on-unsupported-method",
                f.sig.ident
            ));
        }
        visit::visit_impl_item_fn(self, f);
    }
}

pub(super) fn analyze(source: &str, path: &str) -> Result<Report, String> {
    let file = syn::parse_file(source).map_err(|error| error.to_string())?;
    let lines = std::iter::once(0)
        .chain(source.match_indices('\n').map(|(i, _)| i + 1))
        .collect::<Vec<_>>();
    let (_, _, attrs) = attributes(&file.attrs);
    let mut callables = Vec::new();
    let mut misplaced = Misplaced::default();
    misplaced.visit_file(&file);
    let mut diagnostics = misplaced.0;
    walk(
        &file.items,
        "",
        &attrs,
        source,
        &lines,
        &mut callables,
        &mut diagnostics,
    )?;
    let mut seen = BTreeSet::new();
    for test in &callables {
        if !seen.insert(test.name.clone()) {
            diagnostics.insert(format!("{}:duplicate-name", test.name));
        }
    }
    Ok(Report {
        schema: "rust-test-evidence-v1",
        source_path: path.into(),
        source_sha256: crate::digest_hex(source.as_bytes()),
        source_bytes: source.len(),
        callables,
        diagnostics: diagnostics.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::analyze;

    #[test]
    fn separates_direct_macro_and_literal_dead_syntax() -> Result<(), String> {
        let source = r#"
#[test]
#[should_panic(expected = "bad")]
fn sample() {
    fn dormant() { hidden(); }
    fn invoked() { live_nested(); }
    if false { dead_if(); } else { live_else(); }
    while false { dead_loop(); }
    invoked();
    assert_eq!(token_only, nested!(more_tokens));
}
"#;
        let report = analyze(source, "tests/example.rs")?;
        assert_eq!(report.schema, "rust-test-evidence-v1");
        assert_eq!(report.source_sha256, crate::digest_hex(source.as_bytes()));
        assert_eq!(report.callables.len(), 1);
        let row = &report.callables[0];
        assert!(row.negative_control);
        assert!(!row.ignored);
        assert!(row
            .attributes
            .iter()
            .any(|a| a.contains("expected") && a.contains("bad")));
        for name in ["live_nested", "live_else"] {
            assert!(row.identifiers.iter().any(|v| v == name), "{name}");
        }
        for name in ["hidden", "dead_if", "dead_loop", "token_only"] {
            assert!(!row.identifiers.iter().any(|v| v == name), "{name}");
        }
        assert!(row.macro_identifiers.iter().any(|v| v == "token_only"));
        assert!(row.macro_identifiers.iter().any(|v| v == "more_tokens"));
        assert!(row
            .diagnostics
            .iter()
            .any(|v| v == "macro-expansion-unresolved"));
        assert!(source[row.start_byte..row.end_byte].starts_with("fn sample"));
        Ok(())
    }

    #[test]
    fn reports_shadowing_cfg_and_misplaced_negative_control() -> Result<(), String> {
        let source = r#"
#[should_panic] fn not_a_test() {}
#[cfg(test)] mod tests {
    #[test] #[ignore = "slow"] fn example() {
        fn helper() { not_proven(); }
        let helper = || alternate();
        helper();
    }
}
"#;
        let report = analyze(source, "tests/example.rs")?;
        assert!(report
            .diagnostics
            .iter()
            .any(|v| v.contains("should-panic-on-non-test")));
        let row = &report.callables[1];
        assert!(row.ignored);
        assert!(!row.negative_control);
        assert!(row
            .diagnostics
            .iter()
            .any(|v| v.contains("conditional-attribute:cfg")));
        assert!(row
            .diagnostics
            .iter()
            .any(|v| v.contains("nested-call-shadowed:helper")));
        assert!(row.diagnostics.iter().any(|v| v == "deferred-closure"));
        assert!(!row.identifiers.iter().any(|v| v == "not_proven"));
        Ok(())
    }

    #[test]
    fn ordinary_helpers_and_methods_have_separate_source_bound_records() -> Result<(), String> {
        let source = "fn helper() { helper_marker(); } #[test] fn check() { helper(); } impl Thing { fn method(&self) { method_marker(); } }";
        let report = analyze(source, "tests/example.rs")?;
        assert_eq!(report.callables.len(), 3);
        assert!(!report.callables[0].is_test);
        assert!(report.callables[0]
            .identifiers
            .iter()
            .any(|s| s == "helper_marker"));
        assert!(report.callables[1].is_test);
        assert!(report.callables[1]
            .identifiers
            .iter()
            .any(|s| s == "helper"));
        assert!(!report.callables[1]
            .identifiers
            .iter()
            .any(|s| s == "helper_marker"));
        assert!(report.callables[2]
            .diagnostics
            .iter()
            .any(|s| s == "method-dispatch-unresolved"));
        assert!(report.callables[2]
            .identifiers
            .iter()
            .any(|s| s == "method_marker"));
        Ok(())
    }

    #[test]
    fn nested_calls_are_visited_once_with_revisit_diagnostics() -> Result<(), String> {
        let source = r#"
#[test] fn check() {
    fn first() { first_marker(); second(); second(); }
    fn second() { second_marker(); first(); }
    first(); first();
}
"#;
        let report = analyze(source, "tests/example.rs")?;
        let row = &report.callables[0];
        for marker in ["first_marker", "second_marker"] {
            assert!(row.identifiers.iter().any(|v| v == marker));
        }
        for name in ["first", "second"] {
            assert!(row
                .diagnostics
                .contains(&format!("nested-call-revisited:{name}")));
        }
        Ok(())
    }

    #[test]
    fn duplicate_and_unsupported_test_forms_are_explicit() -> Result<(), String> {
        let report = analyze("#[test] fn same() {} #[test] fn same() {} #[tokio::test] async fn future() {} mod other;", "tests/x.rs")?;
        assert_eq!(report.callables.len(), 3);
        assert!(report
            .diagnostics
            .iter()
            .any(|v| v.contains("same:duplicate-name")));
        assert!(report
            .diagnostics
            .iter()
            .any(|v| v.contains("unsupported-attribute:tokio::test")));
        assert!(report
            .diagnostics
            .iter()
            .any(|v| v.contains("external-module-unresolved")));
        assert!(analyze("fn broken(", "tests/x.rs").is_err());
        Ok(())
    }
}
