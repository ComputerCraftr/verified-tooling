// SPDX-License-Identifier: BSD-3-Clause
//! Bounded, atomic JSONL batch transport for the existing source analyses.

use std::collections::HashSet;
use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize};

const MAX_RECORDS: usize = 128;
const MAX_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    Callables,
    Effects,
    RawLiterals,
    FixtureIncludes,
    FixtureShape,
    TestEvidence,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    path: String,
    scope: String,
    source: String,
    mode: Mode,
}

#[derive(Serialize)]
struct Output<'a, T> {
    path: &'a str,
    scope: &'a str,
    mode: Mode,
    report: T,
}

struct LimitedOutput {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for LimitedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|end| end > self.limit)
        {
            return Err(io::Error::other("batch output exceeds limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn parse(data: &[u8]) -> Result<Vec<Request>, String> {
    if data.is_empty() || data.len() > MAX_INPUT_BYTES || data.last() != Some(&b'\n') {
        return Err("empty, oversized or truncated batch input".into());
    }
    let mut requests = Vec::new();
    let mut paths = HashSet::new();
    for line in data[..data.len() - 1].split(|byte| *byte == b'\n') {
        if line.is_empty() || line.len() > MAX_LINE_BYTES || requests.len() == MAX_RECORDS {
            return Err("empty, oversized or excessive batch record".into());
        }
        let request: Request = serde_json::from_slice(line)
            .map_err(|error| format!("invalid batch record: {error}"))?;
        if request.source.len() > MAX_SOURCE_BYTES || !paths.insert(request.path.clone()) {
            return Err("oversized source or duplicate batch path".into());
        }
        requests.push(request);
    }
    Ok(requests)
}

fn render(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let requests = parse(data)?;
    let mut output = LimitedOutput {
        bytes: Vec::new(),
        limit,
    };
    output
        .write_all(b"{\"schema\":\"rust-syn-batch-v1\",\"records\":[")
        .map_err(|error| error.to_string())?;
    for (index, request) in requests.iter().enumerate() {
        if index != 0 {
            output.write_all(b",").map_err(|error| error.to_string())?;
        }
        if matches!(request.mode, Mode::FixtureShape) {
            crate::validate_identity(&request.path, &request.scope)?;
            let report = crate::fixture_includes::shape(&request.source, &request.path);
            serde_json::to_writer(
                &mut output,
                &Output {
                    path: &request.path,
                    scope: &request.scope,
                    mode: request.mode,
                    report,
                },
            )
            .map_err(|error| error.to_string())?;
            continue;
        }
        if matches!(request.mode, Mode::FixtureIncludes) {
            crate::validate_identity(&request.path, &request.scope)?;
            let report = crate::fixture_includes::analyze(&request.source, &request.path)?;
            serde_json::to_writer(
                &mut output,
                &Output {
                    path: &request.path,
                    scope: &request.scope,
                    mode: request.mode,
                    report,
                },
            )
            .map_err(|error| error.to_string())?;
            continue;
        }
        if matches!(request.mode, Mode::TestEvidence) {
            crate::validate_identity(&request.path, &request.scope)?;
            let report = crate::test_evidence::analyze(&request.source, &request.path)?;
            serde_json::to_writer(
                &mut output,
                &Output {
                    path: &request.path,
                    scope: &request.scope,
                    mode: request.mode,
                    report,
                },
            )
            .map_err(|error| error.to_string())?;
            continue;
        }
        if matches!(request.mode, Mode::RawLiterals) {
            crate::validate_identity(&request.path, &request.scope)?;
            let report = crate::literals::analyze(&request.source, &request.path)?;
            serde_json::to_writer(
                &mut output,
                &Output {
                    path: &request.path,
                    scope: &request.scope,
                    mode: request.mode,
                    report,
                },
            )
            .map_err(|error| error.to_string())?;
            continue;
        }
        let report = crate::analyze(&request.source, &request.path, &request.scope)?;
        match request.mode {
            Mode::Callables => serde_json::to_writer(
                &mut output,
                &Output {
                    path: &request.path,
                    scope: &request.scope,
                    mode: request.mode,
                    report,
                },
            ),
            Mode::RawLiterals | Mode::FixtureIncludes | Mode::FixtureShape | Mode::TestEvidence => {
                return Err("invalid mode dispatch".into())
            }
            Mode::Effects => {
                let effects = crate::effects::analyze(&request.source, report)?;
                serde_json::to_writer(
                    &mut output,
                    &Output {
                        path: &request.path,
                        scope: &request.scope,
                        mode: request.mode,
                        report: effects,
                    },
                )
            }
        }
        .map_err(|error| error.to_string())?;
    }
    output
        .write_all(b"]}\n")
        .map_err(|error| error.to_string())?;
    Ok(output.bytes)
}

pub(super) fn run(mut input: impl io::Read) -> Result<Vec<u8>, String> {
    let mut data = Vec::new();
    input
        .by_ref()
        .take((MAX_INPUT_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|error| error.to_string())?;
    render(&data, MAX_OUTPUT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::{parse, render, MAX_INPUT_BYTES, MAX_LINE_BYTES, MAX_RECORDS};

    #[test]
    fn batch_matches_single_file_for_one_and_many() -> Result<(), String> {
        let input = b"{\"path\":\"src/a.rs\",\"scope\":\"engine\",\"source\":\"fn a(){}\",\"mode\":\"callables\"}\n{\"path\":\"src/b.rs\",\"scope\":\"test\",\"source\":\"fn b(){a()}\",\"mode\":\"effects\"}\n";
        let value: serde_json::Value =
            serde_json::from_slice(&render(input, 1_000_000)?).map_err(|e| e.to_string())?;
        let records = value["records"].as_array().ok_or("missing records")?;
        assert_eq!(records.len(), 2);
        let first = serde_json::to_value(crate::analyze("fn a(){}", "src/a.rs", "engine")?)
            .map_err(|e| e.to_string())?;
        let second = crate::analyze("fn b(){a()}", "src/b.rs", "test")?;
        let second = serde_json::to_value(crate::effects::analyze("fn b(){a()}", second)?)
            .map_err(|e| e.to_string())?;
        assert_eq!(records[0]["report"], first);
        assert_eq!(records[1]["report"], second);
        let single = b"{\"path\":\"src/a.rs\",\"scope\":\"engine\",\"source\":\"fn a(){}\",\"mode\":\"callables\"}\n";
        let one: serde_json::Value =
            serde_json::from_slice(&render(single, 1_000_000)?).map_err(|e| e.to_string())?;
        assert_eq!(one["records"][0]["report"], first);
        Ok(())
    }

    #[test]
    fn raw_literal_mode_requires_normalized_path_and_valid_source() -> Result<(), String> {
        let good = br##"{"path":"src/a.rs","scope":"test","source":"const A: &str = r#\"text\"#;","mode":"raw-literals"}
"##;
        let value: serde_json::Value =
            serde_json::from_slice(&render(good, 1_000_000)?).map_err(|e| e.to_string())?;
        assert_eq!(
            value["records"][0]["report"]["literals"]
                .as_array()
                .ok_or("missing literals")?
                .len(),
            1
        );
        let bad = b"{\"path\":\"../a.rs\",\"scope\":\"test\",\"source\":\"fn a(){}\",\"mode\":\"raw-literals\"}\n";
        assert!(render(bad, 1_000_000).is_err());
        Ok(())
    }

    #[test]
    fn test_evidence_mode_is_source_bound_and_rejects_invalid_input() -> Result<(), String> {
        let input = b"{\"path\":\"tests/a.rs\",\"scope\":\"test\",\"source\":\"#[test] fn checks() { verify(); }\",\"mode\":\"test-evidence\"}\n";
        let value: serde_json::Value =
            serde_json::from_slice(&render(input, 1_000_000)?).map_err(|e| e.to_string())?;
        let report = &value["records"][0]["report"];
        assert_eq!(report["schema"], "rust-test-evidence-v1");
        assert_eq!(report["callables"][0]["name"], "checks");
        assert_eq!(
            report["source_sha256"],
            crate::digest_hex(b"#[test] fn checks() { verify(); }")
        );
        let bad = b"{\"path\":\"../bad.rs\",\"scope\":\"test\",\"source\":\"\",\"mode\":\"test-evidence\"}\n";
        assert!(render(bad, 1_000_000).is_err());
        Ok(())
    }

    #[test]
    fn malformed_duplicate_and_truncated_input_fails() {
        let line =
            b"{\"path\":\"a.rs\",\"scope\":\"x\",\"source\":\"fn a(){}\",\"mode\":\"callables\"}\n";
        assert!(parse(&line[..line.len() - 1]).is_err());
        assert!(parse(b"\n").is_err());
        assert!(parse(b"{bad}\n").is_err());
        assert!(parse(b"{\"path\":\"a.rs\",\"path\":\"b.rs\",\"scope\":\"x\",\"source\":\"\",\"mode\":\"callables\"}\n").is_err());
        let mut duplicate = line.to_vec();
        duplicate.extend_from_slice(line);
        assert!(parse(&duplicate).is_err());
        assert!(render(line, 1).is_err());
        let too_many = (0..=MAX_RECORDS).map(|i| format!("{{\"path\":\"{i}.rs\",\"scope\":\"x\",\"source\":\"\",\"mode\":\"callables\"}}\n")).collect::<String>();
        assert!(parse(too_many.as_bytes()).is_err());
        assert!(parse(&vec![b' '; MAX_INPUT_BYTES + 1]).is_err());
        let mut over_line = vec![b' '; MAX_LINE_BYTES + 1];
        over_line.push(b'\n');
        assert!(parse(&over_line).is_err());
    }
}
