//! Process lifecycle: shutdown signals, systemd notification and Windows SCM.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Process-wide shutdown request, set from signal handlers or the SCM.
#[derive(Clone, Default)]
pub struct Shutdown(Arc<AtomicBool>);

impl Shutdown {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn requested(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    #[inline]
    pub fn request(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Registers Ctrl+C and termination signal handlers.
pub fn install_signal_handlers(shutdown: Shutdown) -> std::io::Result<()> {
    ctrlc::set_handler(move || shutdown.request()).map_err(|e| std::io::Error::other(e.to_string()))
}

fn send_sd_notify(message: &[u8]) {
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("NOTIFY_SOCKET").is_some()
            && let Ok(socket) = std::os::unix::net::UnixDatagram::unbound()
        {
            let target = std::env::var_os("NOTIFY_SOCKET").expect("checked above");
            let _ = socket.send_to(message, target);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = message;
}

pub fn notify_ready() {
    send_sd_notify(b"READY=1");
}

pub fn notify_stopping() {
    send_sd_notify(b"STOPPING=1");
}

#[cfg(windows)]
pub mod windows_service_host {
    use std::ffi::OsString;
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_dispatcher;

    use super::*;

    pub const SERVICE_NAME: &str = "CnCNetTunnel";

    windows_service::define_windows_service!(ffi_service_main, service_main);

    /// Outcome of trying to attach to the Windows Service Control Manager.
    pub enum DispatchOutcome {
        /// Started as a service and the dispatcher returned cleanly after it stopped.
        ServiceRan,
        /// The process was not started by the SCM (for example SSH, Task Scheduler,
        /// or an interactive console), so the normal server loop should run.
        NotAService,
        /// The SCM was found but the dispatcher failed for another reason.
        Error(windows_service::Error),
    }

    /// Attaches to the SCM when started as a service; a non-service process
    /// receives `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`.
    pub fn dispatch_if_service() -> DispatchOutcome {
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => DispatchOutcome::ServiceRan,
            Err(windows_service::Error::Winapi(err))
                if err.raw_os_error()
                    == Some(
                        windows_sys::Win32::Foundation::ERROR_FAILED_SERVICE_CONTROLLER_CONNECT as i32,
                    ) =>
            {
                DispatchOutcome::NotAService
            }
            Err(err) => DispatchOutcome::Error(err),
        }
    }

    fn service_main(_arguments: Vec<OsString>) {
        let shutdown = Shutdown::new();
        let flag = shutdown.clone();
        let Ok(status_handle) =
            service_control_handler::register(SERVICE_NAME, move |control| match control {
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    flag.request();
                    ServiceControlHandlerResult::NoError
                }
                _ => ServiceControlHandlerResult::NotImplemented,
            })
        else {
            return;
        };
        let make_status =
            |state: ServiceState, accepted: ServiceControlAccept, exit_code: ServiceExitCode| ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accepted,
                exit_code,
                checkpoint: 0,
                wait_hint: Duration::from_secs(5),
                process_id: None,
            };
        let _ = status_handle.set_service_status(make_status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
        ));
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let worker_shutdown = shutdown.clone();
        let worker = std::thread::Builder::new()
            .name("cncnet-service".to_string())
            .spawn(move || crate::server::run_from_args(&arguments, Some(worker_shutdown)));
        let Ok(worker) = worker else {
            let _ = status_handle.set_service_status(make_status(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::ServiceSpecific(1),
            ));
            return;
        };
        let _ = status_handle.set_service_status(make_status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            ServiceExitCode::Win32(0),
        ));
        let result = worker
            .join()
            .unwrap_or_else(|_| Err("service worker panicked".to_string()));
        if result.is_ok() && !shutdown.requested() {
            let _ = status_handle.set_service_status(make_status(
                ServiceState::Stopped,
                ServiceControlAccept::empty(),
                ServiceExitCode::NO_ERROR,
            ));
            return;
        }
        let _ = status_handle.set_service_status(make_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
        ));
        let exit_code = match result {
            Ok(()) => ServiceExitCode::NO_ERROR,
            Err(_) => ServiceExitCode::ServiceSpecific(1),
        };
        let _ = status_handle.set_service_status(make_status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            exit_code,
        ));
    }
}
