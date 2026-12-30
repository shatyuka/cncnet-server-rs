use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        use cncnet_server::host::windows_service_host::DispatchOutcome;
        match cncnet_server::host::windows_service_host::dispatch_if_service() {
            DispatchOutcome::ServiceRan => return ExitCode::SUCCESS,
            DispatchOutcome::NotAService => {}
            DispatchOutcome::Error(err) => {
                eprintln!("failed to run as a Windows service: {err}");
                return ExitCode::from(1);
            }
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match cncnet_server::server::run_from_args(&args, None) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}
