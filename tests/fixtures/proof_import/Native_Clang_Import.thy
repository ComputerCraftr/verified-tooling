theory Native_Clang_Import imports Main begin
definition imp_sample :: "nat list" where "imp_sample = [105, 110, 116, 32, 115, 97, 109, 112, 108, 101, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 59, 32, 125]"
definition imp_sample_kind :: "nat list" where "imp_sample_kind = [70, 117, 110, 99, 116, 105, 111, 110, 68, 101, 99, 108]"

lemma imported_cpp_bytes: "imp_sample = [105, 110, 116, 32, 115, 97, 109, 112, 108, 101, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 59, 32, 125]"
  by (simp add: imp_sample_def)
lemma imported_cpp_kind: "imp_sample_kind = [70, 117, 110, 99, 116, 105, 111, 110, 68, 101, 99, 108]"
  by (simp add: imp_sample_kind_def)
end
