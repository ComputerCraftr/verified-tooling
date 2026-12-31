// SPDX-License-Identifier: BSD-3-Clause
use verified_tooling_test_owners::collect;

#[test]
fn preserves_borrowed_owner_modules_and_direct_test_flags() {
    let file = syn::parse_file(include_str!("fixtures/tagged.rs")).unwrap();
    let owners = collect(&file).unwrap();
    assert_eq!(owners.len(), 3);
    assert_eq!(owners[0].id, "alpha.one");
    assert_eq!(
        owners[0]
            .modules
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["outer", "inner"]
    );
    assert_eq!(owners[0].function.sig.ident, "first");
    assert_eq!(owners[0].items.len(), 3);
    assert!(!owners[0].ignored);
    assert_eq!(owners[0].should_panic, None);
    assert!(owners[1].ignored);
    assert_eq!(owners[1].should_panic, Some(Some("bad".into())));
    assert_eq!(owners[2].should_panic, Some(None));
}

#[test]
fn rejects_duplicate_malformed_and_misplaced_tags() {
    for source in [
        "#[test] #[doc = \"evidence: same\"] fn a() {} #[test] #[doc = \"evidence: same\"] fn b() {}",
        "#[test] #[doc = \"evidence: a\"] #[doc = \"evidence: b\"] fn a() {}",
        "#[test] #[doc = \"evidence: a\"] fn a() {} #[test] #[doc = \"evidence: b\"] fn a() {}",
        "#[doc = \"evidence: a\"] fn missing_test() {}",
        "#[test] #[doc = \"evidence:a\"] fn malformed() {}",
        "#[test] #[doc = \"evidence: -wrong\"] fn malformed() {}",
        "fn outer() { #[test] #[doc = \"evidence: nested\"] fn nested() {} }",
        "struct S; impl S { #[doc = \"evidence: method\"] fn method() {} }",
        "#[doc = \"evidence: module\"] mod m {}",
        "#[test] #[cfg_attr(any(), doc = \"evidence: hidden\")] fn conditional() {}",
        "#[test] #[should_panic(expected = 1)] #[doc = \"evidence: invalid\"] fn panic_case() {}",
        "#[test] #[test(extra)] #[doc = \"evidence: duplicated\"] fn repeated() {}",
    ] {
        let file = syn::parse_file(source).unwrap();
        assert!(collect(&file).is_err(), "accepted {source}");
    }
}

#[test]
fn untagged_tests_are_not_invented_as_owners() {
    let file =
        syn::parse_file("/// evidence of normal prose\n#[test] fn ordinary() {} mod external;")
            .unwrap();
    assert!(collect(&file).unwrap().is_empty());
}
