// SPDX-License-Identifier: BSD-3-Clause
//! Source observations only. No name, receiver, execution or lifetime proof.

use std::collections::HashMap;

use serde::Serialize;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Block, Expr, ExprCall, ExprMethodCall, ImplItemFn, ItemFn, ItemMod, ItemUse, Macro, UseTree,
};

use crate::{offset, Report};

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Certainty {
    Definite,
    Potential,
    Unknown,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    MutexLock,
    MutexTryLock,
    Allocate,
    AllocateZeroed,
    Reallocate,
    Deallocate,
    ExplicitDrop,
    UnknownCall,
    UnknownMethod,
    Macro,
    ScopeExit,
    UnmappedCallable,
}

#[derive(Debug, Serialize)]
struct Fact {
    callable: Option<String>,
    kind: Kind,
    certainty: Certainty,
    start_byte: usize,
    end_byte: usize,
    syntax: String,
    qualified_path: Option<String>,
    receiver: Option<String>,
    method: Option<String>,
    enclosing_binding: Option<String>,
    lexical_scope_end: Option<usize>,
    drop_argument: Option<String>,
}

#[derive(Debug, Serialize)]
struct Alias {
    module: Vec<String>,
    callable: Option<String>,
    certainty: Certainty,
    absolute: bool,
    start_byte: usize,
    end_byte: usize,
    path: Vec<String>,
    binding: Option<String>,
    glob: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct EffectReport {
    schema: &'static str,
    callable_report: Report,
    facts: Vec<Fact>,
    aliases: Vec<Alias>,
}

struct Scanner<'a> {
    source: &'a str,
    lines: Vec<usize>,
    by_start: HashMap<usize, String>,
    module: Vec<String>,
    current: Option<String>,
    binding: Option<String>,
    scopes: Vec<usize>,
    facts: Vec<Fact>,
    aliases: Vec<Alias>,
    error: Option<String>,
}

impl Scanner<'_> {
    fn bounds(&mut self, span: proc_macro2::Span) -> Option<(usize, usize)> {
        let result = offset(self.source, &self.lines, span.start()).and_then(|start| {
            let end = offset(self.source, &self.lines, span.end())?;
            if start > end {
                return Err("reversed observation span".into());
            }
            Ok((start, end))
        });
        match result {
            Ok(bounds) => Some(bounds),
            Err(error) => {
                self.error = Some(error);
                None
            }
        }
    }

    fn record(
        &mut self,
        kind: Kind,
        certainty: Certainty,
        span: proc_macro2::Span,
        path: Option<String>,
        receiver: Option<String>,
    ) {
        if let Some((start, end)) = self.bounds(span) {
            self.facts.push(Fact {
                callable: self.current.clone(),
                kind,
                certainty,
                start_byte: start,
                end_byte: end,
                syntax: self.source[start..end].into(),
                qualified_path: path,
                receiver,
                method: None,
                enclosing_binding: self.binding.clone(),
                lexical_scope_end: self.scopes.last().copied(),
                drop_argument: None,
            });
        }
    }

    fn body(&mut self, signature: &syn::Signature, body: &Block) {
        let Some((start, _)) = self.bounds(signature.span()) else {
            return;
        };
        let Some(identity) = self.by_start.get(&start).cloned() else {
            self.record(
                Kind::UnmappedCallable,
                Certainty::Unknown,
                signature.span(),
                None,
                None,
            );
            return;
        };
        let previous = self.current.replace(identity);
        self.visit_block(body);
        self.current = previous;
    }
}

fn classify(path: &syn::Path) -> Option<Kind> {
    if path
        .segments
        .iter()
        .any(|part| !matches!(part.arguments, syn::PathArguments::None))
    {
        return None;
    }
    let parts: Vec<String> = path
        .segments
        .iter()
        .map(|part| part.ident.to_string())
        .collect();
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    match parts.as_slice() {
        ["std", "sync", "Mutex", "lock"] => Some(Kind::MutexLock),
        ["std", "sync", "Mutex", "try_lock"] => Some(Kind::MutexTryLock),
        ["std", "alloc", "alloc"] => Some(Kind::Allocate),
        ["std", "alloc", "alloc_zeroed"] => Some(Kind::AllocateZeroed),
        ["std", "alloc", "realloc"] => Some(Kind::Reallocate),
        ["std", "alloc", "dealloc"] => Some(Kind::Deallocate),
        ["std" | "core", "mem", "drop"] => Some(Kind::ExplicitDrop),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for Scanner<'_> {
    fn visit_item_mod(&mut self, module: &'ast ItemMod) {
        self.module.push(module.ident.to_string());
        visit::visit_item_mod(self, module);
        self.module.pop();
    }

    fn visit_item_use(&mut self, item: &'ast ItemUse) {
        let Some((start, end)) = self.bounds(item.span()) else {
            return;
        };
        let mut pending = vec![(&item.tree, Vec::<String>::new())];
        while let Some((tree, mut path)) = pending.pop() {
            match tree {
                UseTree::Path(part) => {
                    path.push(part.ident.to_string());
                    pending.push((&part.tree, path));
                }
                UseTree::Name(name) => {
                    path.push(name.ident.to_string());
                    self.aliases.push(Alias {
                        module: self.module.clone(),
                        callable: self.current.clone(),
                        certainty: Certainty::Definite,
                        absolute: item.leading_colon.is_some(),
                        start_byte: start,
                        end_byte: end,
                        path,
                        binding: Some(name.ident.to_string()),
                        glob: false,
                    });
                }
                UseTree::Rename(name) => {
                    path.push(name.ident.to_string());
                    self.aliases.push(Alias {
                        module: self.module.clone(),
                        callable: self.current.clone(),
                        certainty: Certainty::Definite,
                        absolute: item.leading_colon.is_some(),
                        start_byte: start,
                        end_byte: end,
                        path,
                        binding: Some(name.rename.to_string()),
                        glob: false,
                    });
                }
                UseTree::Glob(_) => self.aliases.push(Alias {
                    module: self.module.clone(),
                    callable: self.current.clone(),
                    certainty: Certainty::Definite,
                    absolute: item.leading_colon.is_some(),
                    start_byte: start,
                    end_byte: end,
                    path,
                    binding: None,
                    glob: true,
                }),
                UseTree::Group(group) => {
                    for item in &group.items {
                        pending.push((item, path.clone()));
                    }
                }
            }
        }
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        self.body(&item.sig, &item.block);
    }
    fn visit_impl_item_fn(&mut self, item: &'ast ImplItemFn) {
        self.body(&item.sig, &item.block);
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        let previous = self.binding.clone();
        self.binding = match &local.pat {
            syn::Pat::Ident(pattern) if pattern.subpat.is_none() => Some(pattern.ident.to_string()),
            _ => None,
        };
        visit::visit_local(self, local);
        self.binding = previous;
    }
    fn visit_block(&mut self, block: &'ast Block) {
        let end = self.bounds(block.span()).map(|(_, end)| end);
        if let Some(end) = end {
            self.scopes.push(end);
        }
        visit::visit_block(self, block);
        if let Some(end) = end {
            self.facts.push(Fact {
                callable: self.current.clone(),
                kind: Kind::ScopeExit,
                certainty: Certainty::Unknown,
                start_byte: end,
                end_byte: end,
                syntax: String::new(),
                qualified_path: None,
                receiver: None,
                method: None,
                enclosing_binding: None,
                lexical_scope_end: Some(end),
                drop_argument: None,
            });
            self.scopes.pop();
        }
    }
    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        let candidate = match call.func.as_ref() {
            Expr::Path(path) if path.qself.is_none() => Some(&path.path),
            _ => None,
        };
        let path_text = candidate.and_then(|path| {
            self.bounds(path.span())
                .map(|(start, end)| self.source[start..end].to_string())
        });
        if let Some(kind) = candidate.and_then(classify) {
            let is_drop = matches!(kind, Kind::ExplicitDrop);
            let argument = if is_drop && call.args.len() == 1 {
                call.args.first().and_then(|arg| {
                    self.bounds(arg.span())
                        .map(|(start, end)| self.source[start..end].to_string())
                })
            } else {
                None
            };
            let prior_len = self.facts.len();
            self.record(kind, Certainty::Potential, call.span(), path_text, None);
            if let Some(fact) = self.facts.get_mut(prior_len) {
                fact.drop_argument = argument;
            }
        } else {
            self.record(
                Kind::UnknownCall,
                Certainty::Unknown,
                call.span(),
                path_text,
                None,
            );
        }
        visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let receiver = self
            .bounds(call.receiver.span())
            .map(|(start, end)| self.source[start..end].to_string());
        let prior_len = self.facts.len();
        self.record(
            Kind::UnknownMethod,
            Certainty::Unknown,
            call.span(),
            None,
            receiver,
        );
        if let Some(fact) = self.facts.get_mut(prior_len) {
            fact.method = Some(call.method.to_string());
        }
        visit::visit_expr_method_call(self, call);
    }
    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.record(Kind::Macro, Certainty::Unknown, mac.span(), None, None);
    }
}

pub(super) fn analyze(source: &str, report: Report) -> Result<EffectReport, String> {
    let syntax = syn::parse_file(source).map_err(|error| format!("Rust parse failed: {error}"))?;
    let mut by_start = HashMap::new();
    for item in &report.callables {
        if by_start
            .insert(item.start_byte, item.identity.clone())
            .is_some()
        {
            return Err("ambiguous callable span".into());
        }
    }
    let mut scanner = Scanner {
        source,
        lines: std::iter::once(0)
            .chain(source.match_indices('\n').map(|(at, _)| at + 1))
            .collect(),
        by_start,
        module: Vec::new(),
        current: None,
        binding: None,
        scopes: Vec::new(),
        facts: Vec::new(),
        aliases: Vec::new(),
        error: None,
    };
    scanner.visit_file(&syntax);
    if let Some(error) = scanner.error {
        return Err(error);
    }
    Ok(EffectReport {
        schema: "rust-effects-v1",
        callable_report: report,
        facts: scanner.facts,
        aliases: scanner.aliases,
    })
}

#[cfg(test)]
mod tests {
    use super::analyze;

    #[test]
    fn lexical_operations_aliases_and_unknown_receivers_are_distinct() -> Result<(), String> {
        let source = "use std::sync::Mutex as M; fn work(m: &M<()>, p: *mut u8, l: std::alloc::Layout){ let _g=m.lock(); unsafe { std::alloc::alloc(l); std::alloc::alloc_zeroed(l); std::alloc::realloc(p,l,4); std::alloc::dealloc(p,l); } std::mem::drop(m); custom::alloc(); }";
        let callable = crate::analyze(source, "src/effects.rs", "scope")?;
        let json = serde_json::to_value(analyze(source, callable)?).map_err(|e| e.to_string())?;
        let facts = json["facts"].as_array().ok_or("missing facts")?;
        for kind in [
            "allocate",
            "allocate-zeroed",
            "reallocate",
            "deallocate",
            "explicit-drop",
        ] {
            assert!(facts
                .iter()
                .any(|f| f["kind"] == kind && f["certainty"] == "potential"));
        }
        assert!(facts.iter().any(|f| f["kind"] == "unknown-method"
            && f["method"] == "lock"
            && f["receiver"] == "m"
            && f["certainty"] == "unknown"));
        assert!(facts
            .iter()
            .any(|f| f["kind"] == "unknown-call" && f["qualified_path"] == "custom::alloc"));
        assert!(facts.iter().any(|f| f["kind"] == "scope-exit"
            && f["certainty"] == "unknown"
            && f["start_byte"] == f["end_byte"]));
        assert_eq!(json["aliases"][0]["binding"], "M");
        assert_eq!(json["aliases"][0]["certainty"], "definite");
        Ok(())
    }

    #[test]
    fn qualified_mutex_is_only_potential_and_nested_callables_are_unknown() -> Result<(), String> {
        let source = "fn f(m: &std::sync::Mutex<()>) { fn nested(){ panic!() } let _ = std::sync::Mutex::lock(m); nested(); }";
        let callable = crate::analyze(source, "src/mutex.rs", "scope")?;
        let json = serde_json::to_value(analyze(source, callable)?).map_err(|e| e.to_string())?;
        let facts = json["facts"].as_array().ok_or("missing facts")?;
        assert!(facts
            .iter()
            .any(|f| f["kind"] == "mutex-lock" && f["certainty"] == "potential"));
        assert!(facts
            .iter()
            .any(|f| f["kind"] == "unmapped-callable" && f["certainty"] == "unknown"));
        Ok(())
    }
}
