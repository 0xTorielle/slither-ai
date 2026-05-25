use clap::Parser;
use colored::*;
use slither_ai::{scan_path, OutputFormat, Severity};
use std::process;

#[derive(Parser, Debug)]
#[command(name = "slither-ai", about = "AI-enhanced static analysis for Solidity smart contracts")]
struct Cli {
    /// Path to Solidity file or directory to scan
    #[arg(short, long)]
    path: String,

    /// Minimum severity to report (low, medium, high, critical)
    #[arg(short, long, default_value = "low")]
    severity: String,

    /// Output format (text, json)
    #[arg(short, long, default_value = "text")]
    format: String,
}

fn main() {
    let cli = Cli::parse();

    let min_severity = match cli.severity.to_lowercase().as_str() {
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => {
            eprintln!("{}", "Invalid severity. Use: low, medium, high, critical".red());
            process::exit(1);
        }
    };

    let format = match cli.format.to_lowercase().as_str() {
        "json" => OutputFormat::Json,
        _ => OutputFormat::Text,
    };

    match scan_path(&cli.path, min_severity, format) {
        Ok(report) => match format {
            OutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            }
            OutputFormat::Text => {
                print_text_report(&report);
            }
        },
        Err(e) => {
            eprintln!("{} {}", "Error:".red().bold(), e);
            process::exit(1);
        }
    }
}

fn print_text_report(report: &slither_ai::Report) {
    println!("{}", "═══════════════════════════════════════════════".cyan());
    println!(" {} {}", "Slither-AI".bold().cyan(), "Static Analysis Report".cyan());
    println!("{}", "═══════════════════════════════════════════════".cyan());
    println!();

    for fr in &report.file_reports {
        println!(" {} {}", "📄".to_string(), fr.file.bold());
        if fr.findings.is_empty() {
            println!("   {}", "No issues found ✓".green());
        } else {
            for f in &fr.findings {
                let sev = match f.severity {
                    Severity::Critical => format!("[{}]", f.severity).red().bold(),
                    Severity::High => format!("[{}]", f.severity).red(),
                    Severity::Medium => format!("[{}]", f.severity).yellow(),
                    Severity::Low => format!("[{}]", f.severity).blue(),
                };
                println!("   {} {} (line {})", sev, f.name, f.line);
                println!("     {}", f.description.dimmed());
            }
        }
        println!();
    }

    println!("{}", "═══════════════════════════════════════════════".cyan());
    println!(" Total findings: {}", report.total_findings.to_string().bold());
    println!("   Critical: {}  High: {}  Medium: {}  Low: {}",
        report.critical_count.to_string().red().bold(),
        report.high_count.to_string().red(),
        report.medium_count.to_string().yellow(),
        report.low_count.to_string().blue(),
    );
    println!("{}", "═══════════════════════════════════════════════".cyan());
}
