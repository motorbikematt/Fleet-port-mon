use std::ffi::OsString;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::watch;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

type ServiceRunnerFn = Box<dyn FnOnce(watch::Receiver<bool>) -> Result<(), String> + Send>;

struct PendingService {
    service_name: String,
    runner: MutexOption<ServiceRunnerFn>,
}

struct MutexOption<T>(std::sync::Mutex<Option<T>>);

static GLOBAL_SERVICE: OnceLock<PendingService> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn run_as_windows_service<F>(service_name: &str, runner: F) -> Result<(), String>
where
    F: FnOnce(watch::Receiver<bool>) -> Result<(), String> + Send + 'static,
{
    let _ = GLOBAL_SERVICE.set(PendingService {
        service_name: service_name.to_string(),
        runner: MutexOption(std::sync::Mutex::new(Some(Box::new(runner)))),
    });

    service_dispatcher::start(service_name, ffi_service_main)
        .map_err(|e| format!("Windows Service dispatcher failed: {e}"))
}

fn service_main(_arguments: Vec<OsString>) {
    let Some(pending) = GLOBAL_SERVICE.get() else {
        return;
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let Ok(status_handle) =
        service_control_handler::register(&pending.service_name, event_handler)
    else {
        return;
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    let exit_code = if let Some(runner) = pending.runner.0.lock().unwrap().take() {
        match runner(shutdown_rx) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    } else {
        1
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}
