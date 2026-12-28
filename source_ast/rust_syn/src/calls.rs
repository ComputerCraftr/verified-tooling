// SPDX-License-Identifier: BSD-3-Clause
//! Conservative same-file, same-module free-function call resolution.

use std::collections::{HashMap, HashSet};

use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, ExprCall, ExprMethodCall, GenericParam, Item, Macro, PatIdent,
    Signature,
};

use crate::Callable;

#[derive(Debug)]
enum Site {
    Candidate {
        name: String,
        qualified: bool,
        text: String,
    },
    Unknown(String),
}

#[derive(Default)]
struct Scanner {
    sites: Vec<Site>,
    bindings: HashSet<String>,
    blocked: bool,
}

impl<'ast> Visit<'ast> for Scanner {
    fn visit_expr(&mut self, expression: &'ast Expr) {
        if matches!(expression, Expr::Verbatim(_)) {
            self.blocked = true;
            self.sites.push(Site::Unknown("opaque-expression".into()));
        } else {
            visit::visit_expr(self, expression);
        }
    }

    fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {
        self.blocked = true;
        self.sites.push(Site::Unknown("async-block".into()));
    }

    fn visit_pat_ident(&mut self, pattern: &'ast PatIdent) {
        self.bindings.insert(pattern.ident.to_string());
        visit::visit_pat_ident(self, pattern);
    }

    fn visit_generic_param(&mut self, parameter: &'ast GenericParam) {
        match parameter {
            GenericParam::Type(value) => {
                self.bindings.insert(value.ident.to_string());
            }
            GenericParam::Const(value) => {
                self.bindings.insert(value.ident.to_string());
            }
            GenericParam::Lifetime(_) => {}
        }
        visit::visit_generic_param(self, parameter);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        let text = format!("call:{}", call.func.to_token_stream());
        let candidate = match call.func.as_ref() {
            Expr::Path(path) if path.qself.is_none() && path.path.leading_colon.is_none() => {
                let parts: Vec<_> = path.path.segments.iter().collect();
                match parts.as_slice() {
                    [name]
                        if matches!(
                            name.arguments,
                            syn::PathArguments::None | syn::PathArguments::AngleBracketed(_)
                        ) =>
                    {
                        Some((name.ident.to_string(), false))
                    }
                    [prefix, name]
                        if prefix.ident == "self"
                            && matches!(prefix.arguments, syn::PathArguments::None)
                            && matches!(
                                name.arguments,
                                syn::PathArguments::None | syn::PathArguments::AngleBracketed(_)
                            ) =>
                    {
                        Some((name.ident.to_string(), true))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        self.sites.push(match candidate {
            Some((name, qualified)) => Site::Candidate {
                name,
                qualified,
                text,
            },
            None => Site::Unknown(text),
        });
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        self.sites.push(Site::Unknown(format!(
            "method:{}:{}",
            call.receiver.to_token_stream(),
            call.method
        )));
        visit::visit_expr_method_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.blocked = true;
        self.sites.push(Site::Unknown(format!(
            "macro:{}",
            mac.path.to_token_stream()
        )));
    }

    fn visit_attribute(&mut self, _: &'ast Attribute) {
        // Conditional and procedural expression attributes are not evaluated.
        self.blocked = true;
    }

    fn visit_item(&mut self, _: &'ast Item) {
        // Nested definitions have a separate scope and may introduce names.
        self.blocked = true;
        self.sites.push(Site::Unknown("nested-item".into()));
    }

    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {
        // Calls in a closure have separate execution and capture semantics.
        self.blocked = true;
        self.sites.push(Site::Unknown("closure".into()));
    }
}

pub(super) struct Context {
    module: Vec<String>,
    free: bool,
    eligible: bool,
    sites: Vec<Site>,
    bindings: HashSet<String>,
}

pub(super) fn scan(
    sig: &Signature,
    body: &Block,
    module: &[String],
    free: bool,
    eligible: bool,
) -> Context {
    let mut scanner = Scanner::default();
    scanner.visit_signature(sig);
    scanner.visit_block(body);
    Context {
        module: module.to_vec(),
        free,
        eligible: eligible && sig.asyncness.is_none() && !scanner.blocked,
        sites: scanner.sites,
        bindings: scanner.bindings,
    }
}

pub(super) fn conditional(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attribute| {
        attribute.path().is_ident("cfg")
            || attribute.path().is_ident("cfg_attr")
            || attribute.path().is_ident("test")
    })
}

pub(super) fn module_blocked(items: &[Item]) -> bool {
    items.iter().any(|item| {
        matches!(
            item,
            Item::Use(_)
                | Item::Macro(_)
                | Item::ExternCrate(_)
                | Item::ForeignMod(_)
                | Item::Verbatim(_)
                | Item::Const(_)
                | Item::Static(_)
                | Item::Struct(_)
        ) || matches!(item, Item::Mod(module) if module.content.is_none())
    })
}

pub(super) fn resolve(
    records: &mut [Callable],
    contexts: &[Context],
    path: &str,
) -> Result<(), String> {
    if records.len() != contexts.len() {
        return Err("call-resolution record/context mismatch".into());
    }
    let mut names: HashMap<(Vec<String>, String), Vec<usize>> = HashMap::new();
    for (index, (record, context)) in records.iter().zip(contexts).enumerate() {
        if context.free {
            let name = record
                .qualified_name
                .rsplit("::")
                .next()
                .unwrap_or_default()
                .to_owned();
            names
                .entry((context.module.clone(), name))
                .or_default()
                .push(index);
        }
    }
    let ids: Vec<_> = records
        .iter()
        .map(|record| record.identity.clone())
        .collect();
    for (record, context) in records.iter_mut().zip(contexts) {
        record.resolved_calls.clear();
        record.unresolved_calls.clear();
        for site in &context.sites {
            let (resolved, text) = match site {
                Site::Candidate {
                    name,
                    qualified,
                    text,
                } => {
                    let targets = names.get(&(context.module.clone(), name.clone()));
                    let target = targets
                        .filter(|indices| indices.len() == 1)
                        .and_then(|indices| indices.first())
                        .copied();
                    let usable = context.free
                        && context.eligible
                        && (*qualified || !context.bindings.contains(name));
                    (
                        target
                            .filter(|index| usable && contexts[*index].eligible)
                            .map(|index| ids[index].clone()),
                        text,
                    )
                }
                Site::Unknown(text) => (None, text),
            };
            if let Some(target) = resolved {
                record.resolved_calls.push(target);
            } else {
                record.unresolved_calls.push(format!("{path}::{text}"));
            }
        }
    }
    Ok(())
}
