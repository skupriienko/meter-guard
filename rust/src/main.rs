use std::env;
use std::process;

use meter_guard_rs::{normalize_dahlia_decimal, IdempotencyDeduplicator};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: meter-guard-rs <quantize <value> | key <tenant> <event> <ref>>");
        process::exit(1);
    }
    match args[1].as_str() {
        "quantize" => {
            if args.len() < 3 {
                eprintln!("Missing value argument");
                process::exit(1);
            }
            match normalize_dahlia_decimal(&args[2]) {
                Ok(v) => println!("{v}"),
                Err(err) => {
                    eprintln!("Error: {err}");
                    process::exit(2);
                }
            }
        }
        "key" => {
            if args.len() < 5 {
                eprintln!("Usage: meter-guard-rs key <tenant> <event> <ref>");
                process::exit(1);
            }
            let h = IdempotencyDeduplicator::key_hash(&args[2], &args[3], &args[4]);
            println!("{h:016x}");
        }
        _ => {
            eprintln!("Unknown subcommand: {}", args[1]);
            process::exit(1);
        }
    }
}
