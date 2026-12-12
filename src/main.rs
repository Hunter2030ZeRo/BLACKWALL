#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use blackwall_daemon::{Result, SystemIntegrity};

const USAGE: &str = "\
BLACKWALL\n\
\n\
  blackwall validate <config.json>\n\
  blackwall serve <config.json> <control.sock>\n\
  blackwall status <control.sock>\n\
  blackwall security <control.sock> <route-id> <authorization_bypass|data_exposure|integrity_violation|clear>\n\
  blackwall integrity <control.sock> <asset-id> <unknown|nominal|degraded|damaged|compromised>\n";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("blackwall: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command] if command == "--help" || command == "-h" => print!("{USAGE}"),
        [command, config] if command == "validate" => {
            blackwall_daemon::validate(Path::new(config))?;
            println!("Configuration valid");
        }
        [command, config, socket] if command == "serve" => {
            blackwall_daemon::serve(Path::new(config), Path::new(socket))?;
        }
        [command, socket] if command == "status" => {
            io::stdout()
                .lock()
                .write_all(&blackwall_daemon::status(Path::new(socket))?)?;
        }
        [command, socket, route, finding] if command == "security" => {
            blackwall_daemon::report_security(
                Path::new(socket),
                route.to_str().unwrap_or("").parse()?,
                finding.to_str().unwrap_or(""),
            )?;
        }
        [command, socket, asset, state] if command == "integrity" => {
            let asset = asset.to_str().unwrap_or("").parse()?;
            let status = match state.to_str() {
                Some("unknown") => SystemIntegrity::Unknown,
                Some("nominal") => SystemIntegrity::Nominal,
                Some("degraded") => SystemIntegrity::Degraded,
                Some("damaged") => SystemIntegrity::Damaged,
                Some("compromised") => SystemIntegrity::Compromised,
                _ => return Err(io::Error::other("unknown integrity state").into()),
            };
            blackwall_daemon::record_integrity(Path::new(socket), asset, status)?;
        }
        _ => return Err(io::Error::other(format!("invalid arguments\n\n{USAGE}")).into()),
    }
    Ok(())
}
