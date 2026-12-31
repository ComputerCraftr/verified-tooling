// SPDX-License-Identifier: BSD-3-Clause
//! Extract tagged test owners from a borrowed Rust syntax tree.
//!
//! This reports syntax, not name resolution, conditional compilation, execution,
//! or the semantics of an evidence obligation. External modules must be parsed
//! and checked separately by the caller.

use std::collections::HashSet;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprLit, ItemFn, ItemMod, Lit, Meta};

/// A test function and its lexical, borrowed inline-module path.
pub struct Owner<'a> {
    pub id: String,
    pub modules: Vec<&'a syn::Ident>,
    /// The function's immediate lexical module items, for caller-owned lookup.
    pub items: &'a [syn::Item],
    pub function: &'a ItemFn,
    pub ignored: bool,
    /// `None` means no `should_panic`; `Some(None)` means any panic.
    pub should_panic: Option<Option<String>>,
}

fn tag(attribute: &Attribute) -> Result<Option<String>, String> {
    tag_meta(&attribute.meta)
}

fn tag_meta(meta: &Meta) -> Result<Option<String>, String> {
    if meta.path().is_ident("cfg_attr") {
        let parts = meta
            .require_list()
            .map_err(|_| "invalid cfg_attr")?
            .parse_args_with(syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated)
            .map_err(|_| "invalid cfg_attr")?;
        for nested in parts.iter().skip(1) {
            if tag_meta(nested)?.is_some() {
                return Err("conditional evidence tags are unsupported".into());
            }
        }
    }
    if !meta.path().is_ident("doc") {
        return Ok(None);
    }
    let text = match meta {
        Meta::NameValue(value) => match &value.value {
            Expr::Lit(ExprLit {
                lit: Lit::Str(text),
                ..
            }) => text.value(),
            _ => return Err("nonliteral doc attribute".into()),
        },
        Meta::List(list) if list.tokens.to_string().contains("evidence:") => {
            return Err("malformed evidence tag".into());
        }
        Meta::List(_) | Meta::Path(_) => return Ok(None),
    };
    let text = text.trim();
    if !text.starts_with("evidence:") {
        return Ok(None);
    }
    let id = text
        .strip_prefix("evidence: ")
        .ok_or("malformed evidence tag")?;
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
    {
        return Err("invalid evidence identifier".into());
    }
    Ok(Some(id.into()))
}

fn flags(attrs: &[Attribute]) -> Result<(bool, Option<Option<String>>), String> {
    let mut ignored = false;
    let mut panic = None;
    for attr in attrs {
        if attr.path().is_ident("ignore") {
            if ignored {
                return Err("duplicate ignore attribute".into());
            }
            match &attr.meta {
                Meta::Path(_) => {}
                Meta::NameValue(value)
                    if matches!(
                        &value.value,
                        Expr::Lit(ExprLit {
                            lit: Lit::Str(_),
                            ..
                        })
                    ) => {}
                _ => return Err("unsupported ignore attribute".into()),
            }
            ignored = true;
        }
        if attr.path().is_ident("should_panic") {
            if panic.is_some() {
                return Err("duplicate should_panic attribute".into());
            }
            let expected = match &attr.meta {
                Meta::Path(_) => None,
                Meta::List(_) => {
                    let mut expected = None;
                    attr.parse_nested_meta(|meta| {
                        if !meta.path.is_ident("expected") || expected.is_some() {
                            return Err(meta.error("unsupported should_panic argument"));
                        }
                        expected = Some(meta.value()?.parse::<syn::LitStr>()?.value());
                        Ok(())
                    })
                    .map_err(|error| error.to_string())?;
                    Some(expected.ok_or("missing panic expectation")?)
                }
                _ => return Err("unsupported should_panic attribute".into()),
            };
            panic = Some(expected);
        }
    }
    Ok((ignored, panic))
}

#[derive(Default)]
struct Collector<'a> {
    modules: Vec<&'a syn::Ident>,
    items: Option<&'a [syn::Item]>,
    block_depth: usize,
    accepted: HashSet<*const Attribute>,
    ids: HashSet<String>,
    paths: HashSet<String>,
    owners: Vec<Owner<'a>>,
    error: Option<String>,
}

impl<'a> Visit<'a> for Collector<'a> {
    fn visit_item_mod(&mut self, module: &'a ItemMod) {
        self.modules.push(&module.ident);
        let previous = self.items;
        if let Some((_, items)) = &module.content {
            self.items = Some(items);
        }
        visit::visit_item_mod(self, module);
        self.items = previous;
        self.modules.pop();
    }

    fn visit_block(&mut self, block: &'a syn::Block) {
        self.block_depth += 1;
        visit::visit_block(self, block);
        self.block_depth -= 1;
    }

    fn visit_item_fn(&mut self, function: &'a ItemFn) {
        let found: Result<Vec<_>, _> = function
            .attrs
            .iter()
            .filter_map(|attr| match tag(attr) {
                Ok(Some(id)) => Some(Ok((attr, id))),
                Ok(None) => None,
                Err(error) => Some(Err(error)),
            })
            .collect();
        match found {
            Ok(tags) if !tags.is_empty() => {
                let tests: Vec<_> = function
                    .attrs
                    .iter()
                    .filter(|attr| attr.path().is_ident("test"))
                    .collect();
                let path = self
                    .modules
                    .iter()
                    .map(ToString::to_string)
                    .chain(std::iter::once(function.sig.ident.to_string()))
                    .collect::<Vec<_>>()
                    .join("::");
                if tags.len() != 1
                    || self.block_depth != 0
                    || tests.len() != 1
                    || !matches!(tests[0].meta, Meta::Path(_))
                {
                    self.error.get_or_insert_with(|| {
                        "tag requires one module-level #[test] function".into()
                    });
                } else if !self.ids.insert(tags[0].1.clone()) {
                    self.error
                        .get_or_insert_with(|| "duplicate evidence identifier".into());
                } else if !self.paths.insert(path) {
                    self.error
                        .get_or_insert_with(|| "duplicate test owner".into());
                } else {
                    match flags(&function.attrs) {
                        Ok((ignored, should_panic)) => {
                            if let Some(items) = self.items {
                                self.accepted.insert(tags[0].0 as *const Attribute);
                                self.owners.push(Owner {
                                    id: tags[0].1.clone(),
                                    modules: self.modules.clone(),
                                    items,
                                    function,
                                    ignored,
                                    should_panic,
                                });
                            } else {
                                self.error
                                    .get_or_insert_with(|| "missing lexical module".into());
                            }
                        }
                        Err(error) => {
                            self.error.get_or_insert(error);
                        }
                    }
                }
            }
            Err(error) => {
                self.error.get_or_insert(error);
            }
            _ => {}
        }
        visit::visit_item_fn(self, function);
    }

    fn visit_attribute(&mut self, attribute: &'a Attribute) {
        match tag(attribute) {
            Ok(Some(_)) if !self.accepted.contains(&(attribute as *const Attribute)) => {
                self.error
                    .get_or_insert_with(|| "misplaced evidence tag".into());
            }
            Err(error) => {
                self.error.get_or_insert(error);
            }
            _ => {}
        }
        visit::visit_attribute(self, attribute);
    }
}

/// Extract only explicitly tagged, direct module-level test functions.
pub fn collect(file: &syn::File) -> Result<Vec<Owner<'_>>, String> {
    let mut collector = Collector {
        items: Some(&file.items),
        ..Collector::default()
    };
    collector.visit_file(file);
    if let Some(error) = collector.error {
        Err(error)
    } else {
        Ok(collector.owners)
    }
}
