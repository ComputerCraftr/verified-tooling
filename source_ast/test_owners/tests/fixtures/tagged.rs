// SPDX-License-Identifier: BSD-3-Clause
mod outer {
    mod inner {
        #[test]
        #[doc = "evidence: alpha.one"]
        fn first() {}
        #[test]
        #[ignore = "slow"]
        #[should_panic(expected = "bad")]
        #[doc = "evidence: beta-2"]
        fn second() {}
        #[test]
        #[should_panic]
        #[doc = "evidence: gamma"]
        fn third() {}
    }
}
