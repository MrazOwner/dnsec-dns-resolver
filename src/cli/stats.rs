//! `dnsec stats` — print daemon counters as JSON or a table.

use std::process::ExitCode;

use client::Client;
use serde_json::Value;

fn print_value(value: &Value, indent: usize) {
    let pad = " ".repeat(indent);
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (k, v) in keys.into_iter().filter_map(|k| map.get_key_value(k)) {
                match v {
                    Value::Object(_) | Value::Array(_) => {
                        println!("{pad}{k}:");
                        print_value(v, indent + 2);
                    }
                    other => println!("{pad}{k:<28} {other}"),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                println!("{pad}- {item}");
            }
        }
        other => println!("{pad}{other}"),
    }
}

/// Run `dnsec stats [--json]` against the daemon socket.
pub fn run(socket: &str, json: bool) -> ExitCode {
    let mut client = Client::new(socket);
    let counters = match client.stats() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dnsec: stats failed: {e}");
            return ExitCode::from(1);
        }
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&counters).unwrap_or_else(|_| "{}".into())
        );
    } else {
        print_value(&counters, 0);
    }
    ExitCode::SUCCESS
}
