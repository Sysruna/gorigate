// SPDX-License-Identifier: Apache-2.0
use gorigate::{http_healthcheck, serve, AppState, VERSION};
use gorigate_hold::AutonomyLevel;
use std::env;
use std::sync::{Arc, Mutex};

fn parse_autonomy(raw: &str) -> AutonomyLevel {
    match raw.trim().to_uppercase().as_str() {
        "L1" => AutonomyLevel::L1,
        "L2" => AutonomyLevel::L2,
        "L3" => AutonomyLevel::L3,
        _ => AutonomyLevel::L0,
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("healthcheck") {
        let mut url = "http://127.0.0.1:8800/health".to_string();
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--url" && i + 1 < args.len() {
                url = args[i + 1].clone();
                i += 1;
            }
            i += 1;
        }
        match http_healthcheck(&url) {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("healthcheck failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let mut host = env::var("GORIGATE_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let mut port: u16 = env::var("GORIGATE_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(8800);
    let autonomy = parse_autonomy(&env::var("GORIGATE_AUTONOMY").unwrap_or_else(|_| "L0".into()));
    let api_token = env::var("GORIGATE_API_TOKEN").ok().filter(|s| !s.trim().is_empty());

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--host" if i + 1 < args.len() => {
                host = args[i + 1].clone();
                i += 1;
            }
            "--port" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse() {
                    port = p;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    let state = Arc::new(Mutex::new(AppState::new(autonomy, api_token)));
    eprintln!("gorigate v{VERSION} listening on http://{host}:{port} (autonomy={autonomy:?}, dry_run={})", matches!(autonomy, AutonomyLevel::L0));
    if let Err(e) = serve(&host, port, state) {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
