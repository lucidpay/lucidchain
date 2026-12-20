//! av-shield-prover: reads a JSON request on stdin, writes {message, vk_id, binding} JSON on stdout.
//! Fresh OS entropy for every proof. Errors go to stderr; nothing secret is ever printed.
use std::io::{Read, Write};

use av_shield_prover::request::{prove_request, Request};

fn run() -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| format!("stdin: {e}"))?;
    let req: Request = serde_json::from_str(&input).map_err(|e| format!("bad request: {e}"))?;
    let mut entropy = [0u8; 64];
    getrandom::fill(&mut entropy).map_err(|e| format!("no OS entropy: {e}"))?;
    let out = prove_request(&req, &entropy)?;
    let json = serde_json::to_string(&out).map_err(|e| e.to_string())?;
    std::io::stdout().write_all(json.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("av-shield-prover: {e}");
        std::process::exit(1);
    }
}