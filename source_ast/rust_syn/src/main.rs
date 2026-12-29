// SPDX-License-Identifier: BSD-3-Clause
//! Conservative syn callable extraction; not semantic equivalence or resolution.
mod alpha;
mod batch;
mod calls;
mod effects;
mod fixture_includes;
mod literals;
mod test_evidence;

use proc_macro2::{LineColumn, Span};
use quote::ToTokens;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Block, ImplItem, Item, Macro, Signature};

#[derive(Debug, Serialize)]
struct Callable {
    identity: String,
    language: &'static str,
    adapter: &'static str,
    adapter_version: &'static str,
    source_path: String,
    qualified_name: String,
    start_byte: usize,
    end_byte: usize,
    scope_key: String,
    configuration: Vec<String>,
    signature: String,
    body: String,
    normalization: &'static str,
    resolved_calls: Vec<String>,
    unresolved_calls: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Report {
    schema: &'static str,
    source_path: String,
    source_sha256: String,
    source_bytes: usize,
    callables: Vec<Callable>,
    unsupported_items: usize,
    unresolved_calls: usize,
    unresolved_value_paths: usize,
    unresolved_type_paths: usize,
    unresolved_attribute_contexts: usize,
    opaque_callables: usize,
}

fn digest_hex(source: &[u8]) -> String {
    let mut result = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in Sha256::digest(source) {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 15)]));
    }
    result
}

fn offset(source: &str, lines: &[usize], at: LineColumn) -> Result<usize, String> {
    let index = at.line.checked_sub(1).ok_or("source span has no line")?;
    let start = *lines.get(index).ok_or("source span exceeds input lines")?;
    let end = lines.get(index + 1).map_or(source.len(), |next| next - 1);
    let line = &source[start..end];
    // proc_macro2 columns count UTF-8 characters, not bytes.
    let column = line
        .char_indices()
        .map(|(index, _)| index)
        .chain(std::iter::once(line.len()))
        .nth(at.column)
        .ok_or("source span exceeds line")?;
    start
        .checked_add(column)
        .ok_or_else(|| "source span overflow".into())
}

fn attributes(attrs: &[Attribute], owner: &str) -> Vec<String> {
    attrs
        .iter()
        .map(|a| format!("{owner}:{}", a.to_token_stream()))
        .collect()
}

fn unknown_attributes(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attribute| {
        let name = attribute.path().get_ident().map(ToString::to_string);
        !matches!(
            name.as_deref(),
            Some(
                "cfg"
                    | "test"
                    | "inline"
                    | "cold"
                    | "allow"
                    | "warn"
                    | "deny"
                    | "forbid"
                    | "doc"
                    | "must_use"
                    | "track_caller"
                    | "target_feature"
                    | "link_name"
                    | "export_name"
                    | "no_mangle"
                    | "ignore"
                    | "should_panic"
            )
        )
    })
}

#[derive(Default)]
struct UnresolvedSignature(usize);
impl<'ast> Visit<'ast> for UnresolvedSignature {
    fn visit_type_path(&mut self, path: &'ast syn::TypePath) {
        let primitive = path.qself.is_none()
            && path.path.segments.len() == 1
            && path.path.segments.first().is_some_and(|segment| {
                matches!(
                    segment.ident.to_string().as_str(),
                    "bool"
                        | "char"
                        | "str"
                        | "u8"
                        | "u16"
                        | "u32"
                        | "u64"
                        | "u128"
                        | "usize"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "i128"
                        | "isize"
                        | "f32"
                        | "f64"
                ) && matches!(segment.arguments, syn::PathArguments::None)
            });
        self.0 += usize::from(!primitive);
        visit::visit_type_path(self, path);
    }
    fn visit_expr_path(&mut self, _: &'ast syn::ExprPath) {
        self.0 += 1;
    }
    fn visit_macro(&mut self, _: &'ast Macro) {
        self.0 += 1;
    }
}

struct Collector<'a> {
    source: &'a str,
    lines: Vec<usize>,
    path: &'a str,
    base_scope: &'a str,
    records: Vec<Callable>,
    contexts: Vec<calls::Context>,
    unsupported_items: usize,
    unresolved_value_paths: usize,
    unresolved_type_paths: usize,
    unresolved_attribute_contexts: usize,
    opaque_callables: usize,
}

struct CallableInput<'a> {
    sig: &'a Signature,
    body: &'a Block,
    span: Span,
    scope: String,
    cfg: Vec<String>,
    module: &'a [String],
    uncertain_attributes: bool,
    resolution_eligible: bool,
    is_free: bool,
}

impl Collector<'_> {
    fn callable(&mut self, input: CallableInput<'_>) -> Result<(), String> {
        let CallableInput {
            sig,
            body,
            span,
            scope,
            cfg,
            module,
            uncertain_attributes,
            resolution_eligible,
            is_free,
        } = input;
        let start = offset(self.source, &self.lines, span.start())?;
        let end = offset(self.source, &self.lines, body.span().end())?;
        if start > end {
            return Err("reversed source span".into());
        }
        let name = if module.is_empty() {
            sig.ident.to_string()
        } else {
            format!("{}::{}", module.join("::"), sig.ident)
        };
        let (signature, body_text, normalization, unresolved_value_paths) =
            match alpha::alpha_pair(sig, body) {
                Some((signature, body, unresolved)) => (signature, body, "alpha", unresolved),
                None => {
                    let mut exact = sig.clone();
                    exact.ident = syn::Ident::new("__implementation", exact.ident.span());
                    (
                        exact.to_token_stream().to_string(),
                        body.to_token_stream().to_string(),
                        "exact",
                        0,
                    )
                }
            };
        let mut signature_paths = UnresolvedSignature::default();
        signature_paths.visit_signature(sig);
        signature_paths.0 +=
            usize::from(!sig.generics.params.is_empty() || sig.generics.where_clause.is_some());
        self.unresolved_type_paths += signature_paths.0;
        self.unresolved_value_paths += unresolved_value_paths;
        self.opaque_callables += usize::from(normalization == "exact");
        self.unresolved_attribute_contexts += usize::from(uncertain_attributes);
        let scope = if normalization == "exact"
            || unresolved_value_paths > 0
            || signature_paths.0 > 0
            || uncertain_attributes
        {
            format!("{scope}::unresolved-source:{}", self.path)
        } else {
            scope
        };
        // Attribute order and ownership are semantically relevant, including
        // non-cfg attributes and repeated attributes. Prefixing positions makes
        // the shared policy's sorted configuration retain that exact sequence.
        let configuration = cfg
            .into_iter()
            .enumerate()
            .map(|(index, value)| format!("{index:08}:{value}"))
            .collect();
        self.contexts
            .push(calls::scan(sig, body, module, is_free, resolution_eligible));
        self.records.push(Callable {
            identity: format!("{}::{name}@{start}", self.path),
            language: "rust",
            adapter: "syn",
            adapter_version: "5",
            source_path: self.path.into(),
            qualified_name: name,
            start_byte: start,
            end_byte: end,
            scope_key: scope,
            configuration,
            signature,
            body: body_text,
            normalization,
            resolved_calls: Vec::new(),
            unresolved_calls: Vec::new(),
        });
        Ok(())
    }
    fn items(
        &mut self,
        items: &[Item],
        module: &[String],
        inherited: &[String],
        uncertain_attributes: bool,
        blocked_ancestry: bool,
    ) -> Result<(), String> {
        let blocked = blocked_ancestry || calls::module_blocked(items);
        for item in items {
            match item {
                Item::Fn(function) => {
                    let mut cfg = inherited.to_vec();
                    cfg.extend(attributes(&function.attrs, "function"));
                    let scope = format!("{}::module:{}::free", self.base_scope, module.join("::"));
                    self.callable(CallableInput {
                        sig: &function.sig,
                        body: &function.block,
                        span: function.sig.span(),
                        scope,
                        cfg,
                        module,
                        uncertain_attributes: uncertain_attributes
                            || unknown_attributes(&function.attrs),
                        resolution_eligible: !blocked
                            && !uncertain_attributes
                            && !unknown_attributes(&function.attrs)
                            && !calls::conditional(&function.attrs),
                        is_free: true,
                    })?;
                }
                Item::Mod(item) => {
                    if let Some((_, nested)) = &item.content {
                        let mut next = module.to_vec();
                        next.push(item.ident.to_string());
                        let mut cfg = inherited.to_vec();
                        cfg.extend(attributes(&item.attrs, "module"));
                        self.items(
                            nested,
                            &next,
                            &cfg,
                            uncertain_attributes || unknown_attributes(&item.attrs),
                            blocked
                                || calls::conditional(&item.attrs)
                                || unknown_attributes(&item.attrs),
                        )?;
                    } else {
                        // The caller must analyze the external module separately.
                        self.unsupported_items += 1;
                    }
                }
                Item::Impl(item) => {
                    let mut cfg = inherited.to_vec();
                    cfg.extend(attributes(&item.attrs, "impl"));
                    let trait_name = item
                        .trait_
                        .as_ref()
                        .map(|(path, _)| path.to_token_stream().to_string())
                        .unwrap_or_default();
                    let scope = format!(
                        "{}::source:{}::module:{}::impl:{}:{}:{}:{}:{}:{}:{}",
                        self.base_scope,
                        self.path,
                        module.join("::"),
                        item.unsafety.to_token_stream(),
                        item.modifiers.defaultness.to_token_stream(),
                        item.modifiers.polarity.to_token_stream(),
                        item.generics.to_token_stream(),
                        trait_name,
                        item.self_ty.to_token_stream(),
                        item.generics.where_clause.to_token_stream()
                    );
                    for member in &item.items {
                        if let ImplItem::Fn(function) = member {
                            let mut member_cfg = cfg.clone();
                            member_cfg.extend(attributes(&function.attrs, "method"));
                            self.callable(CallableInput {
                                sig: &function.sig,
                                body: &function.block,
                                span: function.sig.span(),
                                scope: scope.clone(),
                                cfg: member_cfg,
                                module,
                                uncertain_attributes: uncertain_attributes
                                    || unknown_attributes(&item.attrs)
                                    || unknown_attributes(&function.attrs),
                                resolution_eligible: false,
                                is_free: false,
                            })?;
                        }
                    }
                }
                Item::Trait(_) | Item::Macro(_) | Item::Verbatim(_) => self.unsupported_items += 1,
                _ => {}
            }
        }
        Ok(())
    }
}

fn validate_identity(path: &str, scope: &str) -> Result<(), String> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || scope.is_empty()
    {
        return Err("path must be normalized and relative; scope must be nonempty".into());
    }
    Ok(())
}

fn analyze(source: &str, path: &str, scope: &str) -> Result<Report, String> {
    validate_identity(path, scope)?;
    let syntax = syn::parse_file(source).map_err(|error| format!("Rust parse failed: {error}"))?;
    let mut collector = Collector {
        source,
        lines: std::iter::once(0)
            .chain(source.match_indices('\n').map(|(at, _)| at + 1))
            .collect(),
        path,
        base_scope: scope,
        records: Vec::new(),
        contexts: Vec::new(),
        unsupported_items: 0,
        unresolved_value_paths: 0,
        unresolved_type_paths: 0,
        unresolved_attribute_contexts: 0,
        opaque_callables: 0,
    };
    collector.items(
        &syntax.items,
        &[],
        &attributes(&syntax.attrs, "file"),
        unknown_attributes(&syntax.attrs),
        calls::conditional(&syntax.attrs) || unknown_attributes(&syntax.attrs),
    )?;
    calls::resolve(&mut collector.records, &collector.contexts, path)?;
    let unresolved_calls = collector
        .records
        .iter()
        .map(|item| item.unresolved_calls.len())
        .sum();
    Ok(Report {
        schema: "typed-callables-v1",
        source_path: path.into(),
        source_sha256: digest_hex(source.as_bytes()),
        source_bytes: source.len(),
        callables: collector.records,
        unsupported_items: collector.unsupported_items,
        unresolved_calls,
        unresolved_value_paths: collector.unresolved_value_paths,
        unresolved_type_paths: collector.unresolved_type_paths,
        unresolved_attribute_contexts: collector.unresolved_attribute_contexts,
        opaque_callables: collector.opaque_callables,
    })
}

fn main() {
    let result = (|| -> Result<(), String> {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.len() == 1 && args[0] == "--batch-jsonl" {
            let output = batch::run(io::stdin().lock())?;
            return std::io::Write::write_all(&mut io::stdout().lock(), &output)
                .map_err(|error| error.to_string());
        }
        if args.len() != 2 && !(args.len() == 3 && args[0] == "--effects") {
            return Err(
                "usage: verified-tooling-rust-clone [--effects] RELATIVE_PATH SCOPE < source.rs | --batch-jsonl < requests.jsonl"
                    .into(),
            );
        }
        let mut source = String::new();
        const INPUT_LIMIT: u64 = 8 * 1024 * 1024;
        io::stdin()
            .take(INPUT_LIMIT + 1)
            .read_to_string(&mut source)
            .map_err(|error| error.to_string())?;
        if source.len() as u64 > INPUT_LIMIT {
            return Err("Rust source exceeds 8 MiB limit".into());
        }
        let effect_mode = args.len() == 3;
        let shift = usize::from(effect_mode);
        let report = analyze(&source, &args[shift], &args[shift + 1])?;
        let json = if effect_mode {
            serde_json::to_string(&effects::analyze(&source, report)?)
        } else {
            serde_json::to_string(&report)
        }
        .map_err(|error| error.to_string())?;
        println!("{json}");
        Ok(())
    })();
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::analyze;

    #[test]
    fn local_free_calls_resolve_direct_and_mutual_edges() -> Result<(), String> {
        let report = analyze(
            "fn direct(n:u8){ if n>0 { direct(n-1); } } fn a(){b()} fn b(){self::a()} fn leaf(){}",
            "src/graph.rs",
            "engine",
        )?;
        let records = &report.callables;
        assert_eq!(records[0].resolved_calls, vec![records[0].identity.clone()]);
        assert_eq!(records[1].resolved_calls, vec![records[2].identity.clone()]);
        assert_eq!(records[2].resolved_calls, vec![records[1].identity.clone()]);
        assert!(records[3].resolved_calls.is_empty());
        assert_eq!(report.unresolved_calls, 0);
        Ok(())
    }

    #[test]
    fn generic_local_calls_resolve_without_guessing_other_paths() -> Result<(), String> {
        let source = "fn a<T>(n:u8){if n>0{b::<T>(n-1)}} fn b<T>(n:u8){if n>0{self::a::<T>(n-1)}} fn other<T>(){ external::a::<T>(); }";
        let report = analyze(source, "src/generic.rs", "engine")?;
        assert_eq!(
            report.callables[0].resolved_calls,
            vec![report.callables[1].identity.clone()]
        );
        assert_eq!(
            report.callables[1].resolved_calls,
            vec![report.callables[0].identity.clone()]
        );
        assert!(report.callables[2].resolved_calls.is_empty());
        assert_eq!(report.unresolved_calls, 1);
        Ok(())
    }

    #[test]
    fn generic_const_argument_calls_are_not_lost() -> Result<(), String> {
        let source =
            "const fn n()->usize{1} fn target<const N:usize>(){} fn caller(){target::<{n()}>()}";
        let report = analyze(source, "src/const.rs", "engine")?;
        assert_eq!(
            report.callables[2].resolved_calls,
            vec![
                report.callables[1].identity.clone(),
                report.callables[0].identity.clone()
            ]
        );
        assert_eq!(report.unresolved_calls, 0);
        Ok(())
    }

    #[test]
    fn ambiguous_cfg_bindings_methods_and_imports_remain_unresolved() -> Result<(), String> {
        let shadow = analyze(
            "fn f(f:fn()){f()} fn target(){} fn caller(target:fn()){target()} ",
            "src/shadow.rs",
            "engine",
        )?;
        assert!(shadow.callables[0].resolved_calls.is_empty());
        assert!(shadow.callables[2].resolved_calls.is_empty());
        assert_eq!(shadow.unresolved_calls, 2);
        let conditional = analyze(
            "#[cfg(feature=\"x\")] fn a(){b()} fn b(){a()} fn z(){}",
            "src/cfg.rs",
            "engine",
        )?;
        assert_eq!(conditional.unresolved_calls, 2);
        assert!(conditional
            .callables
            .iter()
            .all(|record| record.resolved_calls.is_empty()));
        let method = analyze(
            "fn f(){} impl A { fn f(&self){ self.f(); } }",
            "src/method.rs",
            "engine",
        )?;
        assert_eq!(method.unresolved_calls, 1);
        assert!(method.callables[1].resolved_calls.is_empty());
        let imported = analyze(
            "use somewhere::other; fn a(){b()} fn b(){a()}",
            "src/import.rs",
            "engine",
        )?;
        assert_eq!(imported.unresolved_calls, 2);
        Ok(())
    }

    #[test]
    fn lexical_modules_and_opaque_constructs_do_not_invent_edges() -> Result<(), String> {
        let source = "mod one { fn a(){b()} fn b(){} } mod two { fn b(){a()} } fn deferred(){ let _ = || deferred(); }";
        let report = analyze(source, "src/modules.rs", "engine")?;
        assert_eq!(
            report.callables[0].resolved_calls,
            vec![report.callables[1].identity.clone()]
        );
        assert!(report.callables[2].resolved_calls.is_empty());
        assert!(report.callables[3].resolved_calls.is_empty());
        assert_eq!(report.unresolved_calls, 2);
        Ok(())
    }

    #[test]
    fn alpha_bindings_preserve_literals_and_shadowing() -> Result<(), String> {
        let report = analyze("fn a(x:u8)->u8 { let y=x+2; { let x=y; x+1 } } fn b(q:u8)->u8 { let r=q+2; { let q=r; q+1 } } fn c(q:u8)->u8 { let r=q+3; { let q=r; q+1 } }", "src/a.rs", "engine")?;
        assert_eq!(report.callables.len(), 3);
        assert_eq!(report.callables[0].signature, report.callables[1].signature);
        assert_eq!(report.callables[0].body, report.callables[1].body);
        assert_ne!(report.callables[0].body, report.callables[2].body);
        Ok(())
    }

    #[test]
    fn macros_and_calls_are_unresolved_and_fallback_is_exact() -> Result<(), String> {
        let report = analyze(
            "fn a(x:u8) { println!(\"{}\",x); target(x); }",
            "src/a.rs",
            "engine",
        )?;
        assert_eq!(report.callables[0].normalization, "exact");
        assert_eq!(report.unresolved_calls, 2);
        assert_eq!(report.opaque_callables, 1);
        assert!(report.callables[0].resolved_calls.is_empty());
        Ok(())
    }

    #[test]
    fn scope_cfg_and_unicode_byte_spans_are_preserved() -> Result<(), String> {
        let source =
            "mod inner { const LABEL:&str=\"café\"; #[cfg(feature=\"x\")] fn a(x:u8)->u8 { x } }";
        let report = analyze(source, "src/a.rs", "engine")?;
        let item = &report.callables[0];
        assert_eq!(
            &source[item.start_byte..item.end_byte],
            "fn a(x:u8)->u8 { x }"
        );
        assert!(item.scope_key.contains("inner"));
        assert_eq!(item.configuration.len(), 1);
        Ok(())
    }

    #[test]
    fn ordered_semantic_attributes_are_not_discarded() -> Result<(), String> {
        let source = "#[inline] #[cold] fn a(x:u8)->u8{x} #[cold] #[inline] fn b(x:u8)->u8{x} fn c(x:u8)->u8{x}";
        let report = analyze(source, "src/a.rs", "engine")?;
        assert_ne!(
            report.callables[0].configuration,
            report.callables[1].configuration
        );
        assert_ne!(
            report.callables[0].configuration,
            report.callables[2].configuration
        );
        Ok(())
    }

    #[test]
    fn unresolved_data_and_attribute_context_do_not_merge_across_files() -> Result<(), String> {
        let source = "fn a()->u8 { EXTERNAL } #[custom] fn b(x:u8)->u8 { x } fn c(x:u8)->u8 { x }";
        let one = analyze(source, "src/a.rs", "engine")?;
        let two = analyze(source, "src/b.rs", "engine")?;
        assert_eq!(one.unresolved_value_paths, 1);
        assert_eq!(one.unresolved_attribute_contexts, 1);
        assert_ne!(one.callables[0].scope_key, two.callables[0].scope_key);
        assert_ne!(one.callables[1].scope_key, two.callables[1].scope_key);
        assert_eq!(one.callables[2].scope_key, two.callables[2].scope_key);
        Ok(())
    }

    #[test]
    fn unresolved_impl_owner_is_scoped_to_its_source() -> Result<(), String> {
        let source = "impl Thing { fn a(&self)->u8 { 1 } fn b(&self)->u8 { 1 } }";
        let one = analyze(source, "src/a.rs", "engine")?;
        let two = analyze(source, "src/b.rs", "engine")?;
        assert_eq!(one.callables[0].scope_key, one.callables[1].scope_key);
        assert_ne!(one.callables[0].scope_key, two.callables[0].scope_key);
        Ok(())
    }

    #[test]
    fn unresolved_signature_types_are_source_scoped() -> Result<(), String> {
        let source = "fn a(x:Alias)->Alias{x} fn b(x:u8)->u8{x}";
        let one = analyze(source, "src/a.rs", "engine")?;
        let two = analyze(source, "src/b.rs", "engine")?;
        assert_eq!(one.unresolved_type_paths, 2);
        assert_ne!(one.callables[0].scope_key, two.callables[0].scope_key);
        assert_eq!(one.callables[1].scope_key, two.callables[1].scope_key);
        Ok(())
    }

    #[test]
    fn file_level_attributes_are_part_of_the_candidate_key() -> Result<(), String> {
        let one = analyze(
            "#![cfg(feature=\"a\")] fn f(x:u8)->u8{x}",
            "src/a.rs",
            "engine",
        )?;
        let two = analyze(
            "#![cfg(feature=\"b\")] fn f(x:u8)->u8{x}",
            "src/b.rs",
            "engine",
        )?;
        assert_ne!(
            one.callables[0].configuration,
            two.callables[0].configuration
        );
        Ok(())
    }
}
