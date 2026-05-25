use regex::Regex;
use serde::Serialize;
use std::fs;
use std::path::Path;
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Error, Debug)]
pub enum ScanError {
    #[error("Path does not exist: {0}")]
    PathNotFound(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Low => write!(f, "Low"),
            Severity::Medium => write!(f, "Medium"),
            Severity::High => write!(f, "High"),
            Severity::Critical => write!(f, "Critical"),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub line: usize,
}

#[derive(Debug, Serialize)]
pub struct FileReport {
    pub file: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub file_reports: Vec<FileReport>,
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
}

#[derive(Debug, Clone, Copy)]
pub enum OutputFormat {
    Text,
    Json,
}

struct Detector {
    name: &'static str,
    description: &'static str,
    severity: Severity,
    regex: Regex,
}

fn build_detectors() -> Vec<Detector> {
    vec![
        Detector {
            name: "Reentrancy",
            description: "External call before state update — vulnerable to reentrancy attacks. Use Checks-Effects-Interactions pattern.",
            severity: Severity::Critical,
            regex: Regex::new(r"\.\s*call\s*\{.*value").unwrap(),
        },
        Detector {
            name: "Unchecked Send",
            description: "Return value of send/call not checked. Funds may be silently lost.",
            severity: Severity::High,
            regex: Regex::new(r"\.\s*send\s*\(").unwrap(),
        },
        Detector {
            name: "tx.origin Authentication",
            description: "Using tx.origin for authorization is vulnerable to phishing attacks. Use msg.sender instead.",
            severity: Severity::High,
            regex: Regex::new(r"tx\.origin").unwrap(),
        },
        Detector {
            name: "Delegatecall to Untrusted",
            description: "delegatecall to user-controlled address can lead to complete contract takeover.",
            severity: Severity::Critical,
            regex: Regex::new(r"\.\s*delegatecall\s*\(").unwrap(),
        },
        Detector {
            name: "Integer Overflow/Underflow",
            description: "Arithmetic operation without SafeMath or Solidity >=0.8 overflow checks.",
            severity: Severity::Medium,
            regex: Regex::new(r"(\+\+|--)\s*[^=]").unwrap(),
        },
        Detector {
            name: "Unprotected Selfdestruct",
            description: "selfdestruct can be called without access control, destroying the contract.",
            severity: Severity::Critical,
            regex: Regex::new(r"selfdestruct\s*\(").unwrap(),
        },
        Detector {
            name: "Uninitialized Storage Pointer",
            description: "Uninitialized storage variables may point to unexpected storage slots.",
            severity: Severity::High,
            regex: Regex::new(r"(struct|mapping)\s+\w+\s+(storage\s+)?\w+\s*;").unwrap(),
        },
        Detector {
            name: "Arbitrary Location Write",
            description: "Writing to arbitrary storage location via assembly can corrupt contract state.",
            severity: Severity::Critical,
            regex: Regex::new(r"assembly\s*\{[^}]*sstore").unwrap(),
        },
        Detector {
            name: "Weak Pseudo-Random Number",
            description: "Using block variables for randomness is predictable and exploitable.",
            severity: Severity::Medium,
            regex: Regex::new(r"(block\.(timestamp|difficulty|number|blockhash))\s*[+\-*/%]").unwrap(),
        },
        Detector {
            name: "Missing Access Control",
            description: "Public/external function modifying state without onlyOwner or similar modifier.",
            severity: Severity::Medium,
            regex: Regex::new(r"function\s+\w+\s*\([^)]*\)\s*(external|public)\b").unwrap(),
        },
        Detector {
            name: "Floating Pragma",
            description: "Compiler version not locked. Use a fixed pragma to avoid unexpected behavior.",
            severity: Severity::Low,
            regex: Regex::new(r"pragma\s+solidity\s*\^").unwrap(),
        },
        Detector {
            name: "Dangerous ERC20 Interface",
            description: "Using low-level call for token transfers instead of safeTransferFrom.",
            severity: Severity::Medium,
            regex: Regex::new(r"\.\s*transfer\s*\(\s*address").unwrap(),
        },
    ]
}

fn scan_source(source: &str, min_severity: Severity) -> Vec<Finding> {
    let detectors = build_detectors();
    let mut findings = Vec::new();

    for (line_num, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        // skip comments
        if trimmed.starts_with("//") || trimmed.starts_with("*") || trimmed.starts_with("/*") {
            continue;
        }

        for det in &detectors {
            if det.severity < min_severity {
                continue;
            }
            if det.regex.is_match(line) {
                // Skip "Missing Access Control" if access control is present
                if det.name == "Missing Access Control"
                    && (line.contains("onlyOwner")
                        || line.contains("require")
                        || line.contains("msg.sender")
                        || line.contains("modifier"))
                {
                    continue;
                }
                findings.push(Finding {
                    name: det.name.to_string(),
                    description: det.description.to_string(),
                    severity: det.severity,
                    line: line_num + 1,
                });
            }
        }
    }

    // dedupe by (name, line)
    findings.sort_by(|a, b| a.name.cmp(&b.name).then(a.line.cmp(&b.line)));
    findings.dedup_by(|a, b| a.name == b.name && a.line == b.line);

    findings
}

fn scan_file(path: &Path, min_severity: Severity) -> Result<FileReport, ScanError> {
    let source = fs::read_to_string(path)?;
    let findings = scan_source(&source, min_severity);
    Ok(FileReport {
        file: path.display().to_string(),
        findings,
    })
}

pub fn scan_path(path_str: &str, min_severity: Severity, _format: OutputFormat) -> Result<Report, ScanError> {
    let path = Path::new(path_str);
    if !path.exists() {
        return Err(ScanError::PathNotFound(path_str.to_string()));
    }

    let mut file_reports = Vec::new();

    if path.is_file() {
        if path.extension().map_or(false, |e| e == "sol") {
            file_reports.push(scan_file(path, min_severity)?);
        }
    } else {
        for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
            let fpath = entry.path();
            if fpath.extension().map_or(false, |e| e == "sol") {
                file_reports.push(scan_file(fpath, min_severity)?);
            }
        }
    }

    let total_findings = file_reports.iter().map(|r| r.findings.len()).sum();
    let critical_count = file_reports.iter().flat_map(|r| &r.findings).filter(|f| f.severity == Severity::Critical).count();
    let high_count = file_reports.iter().flat_map(|r| &r.findings).filter(|f| f.severity == Severity::High).count();
    let medium_count = file_reports.iter().flat_map(|r| &r.findings).filter(|f| f.severity == Severity::Medium).count();
    let low_count = file_reports.iter().flat_map(|r| &r.findings).filter(|f| f.severity == Severity::Low).count();

    Ok(Report {
        file_reports,
        total_findings,
        critical_count,
        high_count,
        medium_count,
        low_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VULNERABLE_CONTRACT: &str = r#"
pragma solidity ^0.7.0;
contract Bad {
    function withdraw() external {
        msg.sender.send(100);
        balances[msg.sender] = 0;
    }
    function destroy() public {
        selfdestruct(payable(address(0)));
    }
    function auth() public {
        require(tx.origin == owner);
    }
    function delegate(address target) external {
        target.delegatecall(abi.encodeWithSignature("evil()"));
    }
}
"#;

    #[test]
    fn test_detect_unchecked_send() {
        let findings = scan_source(VULNERABLE_CONTRACT, Severity::Low);
        assert!(findings.iter().any(|f| f.name == "Unchecked Send"));
    }

    #[test]
    fn test_detect_selfdestruct() {
        let findings = scan_source(VULNERABLE_CONTRACT, Severity::Low);
        assert!(findings.iter().any(|f| f.name == "Unprotected Selfdestruct"));
    }

    #[test]
    fn test_detect_tx_origin() {
        let findings = scan_source(VULNERABLE_CONTRACT, Severity::Low);
        assert!(findings.iter().any(|f| f.name == "tx.origin Authentication"));
    }

    #[test]
    fn test_detect_delegatecall() {
        let findings = scan_source(VULNERABLE_CONTRACT, Severity::Low);
        assert!(findings.iter().any(|f| f.name == "Delegatecall to Untrusted"));
    }

    #[test]
    fn test_detect_floating_pragma() {
        let findings = scan_source(VULNERABLE_CONTRACT, Severity::Low);
        assert!(findings.iter().any(|f| f.name == "Floating Pragma"));
    }

    #[test]
    fn test_severity_filter() {
        let all = scan_source(VULNERABLE_CONTRACT, Severity::Low);
        let critical_only = scan_source(VULNERABLE_CONTRACT, Severity::Critical);
        assert!(critical_only.len() <= all.len());
        assert!(critical_only.iter().all(|f| f.severity == Severity::Critical));
    }

    #[test]
    fn test_clean_contract() {
        let clean = r#"pragma solidity 0.8.19;"#;
        let findings = scan_source(clean, Severity::Low);
        // only floating pragma would match, but we used fixed pragma
        assert!(findings.iter().all(|f| f.name != "Floating Pragma"));
    }

    #[test]
    fn test_line_numbers() {
        let src = "pragma solidity ^0.8.0;\ncontract X {}\n";
        let findings = scan_source(src, Severity::Low);
        let pragma = findings.iter().find(|f| f.name == "Floating Pragma").unwrap();
        assert_eq!(pragma.line, 1);
    }
}
