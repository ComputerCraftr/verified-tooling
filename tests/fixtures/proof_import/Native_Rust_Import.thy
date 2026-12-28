theory Native_Rust_Import imports Main begin
definition imp_sample :: "nat list" where "imp_sample = [102, 110, 32, 115, 97, 109, 112, 108, 101, 40, 41, 32, 45, 62, 32, 117, 56, 32, 123, 32, 51, 32, 125]"
definition imp_sample_kind :: "nat list" where "imp_sample_kind = [82, 117, 115, 116, 67, 97, 108, 108, 97, 98, 108, 101]"

lemma imported_bytes: "imp_sample = [102, 110, 32, 115, 97, 109, 112, 108, 101, 40, 41, 32, 45, 62, 32, 117, 56, 32, 123, 32, 51, 32, 125]"
  by (simp add: imp_sample_def)
lemma imported_kind: "imp_sample_kind = [82, 117, 115, 116, 67, 97, 108, 108, 97, 98, 108, 101]"
  by (simp add: imp_sample_kind_def)
end
