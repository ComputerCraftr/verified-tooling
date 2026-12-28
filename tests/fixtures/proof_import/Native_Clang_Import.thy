theory Native_Clang_Import imports Main begin
definition imp_sample :: "nat list" where "imp_sample = [105, 110, 116, 32, 115, 97, 109, 112, 108, 101, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 59, 32, 125]"

lemma imported_cpp_bytes: "imp_sample = [105, 110, 116, 32, 115, 97, 109, 112, 108, 101, 40, 41, 32, 123, 32, 114, 101, 116, 117, 114, 110, 32, 51, 59, 32, 125]"
  by (simp add: imp_sample_def)
end
