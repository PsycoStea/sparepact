//! The service: starts the agent as the user, starts it again when it
//! exits (at once for `EXIT_RESTART`, otherwise after a back-off), and kills
//! it on stop by closing its job.

use std::{
    ffi::OsString,
    ptr::{null, null_mut},
    sync::OnceLock,
    time::{Duration, Instant},
};

use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType},
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0},
    System::{
        JobObjects::TerminateJobObject,
        Threading::{CreateEventW, GetExitCodeProcess, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject},
    },
};

use super::{
    Handle, Log, Params, Result, SERVICE_NAME, account_of,
    launch::{self, Profile, StartOptions, Started},
};
use crate::logic::{Backoff, SUPERVISED_ENV, agent_args, command_line, env_block_with};

define_windows_service!(ffi_service_main, service_main);

static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
/// Set when Windows asks the service to stop.
static STOP: OnceLock<Handle> = OnceLock::new();

pub fn dispatch() -> Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| format!("starting the service: {e}"))
}

fn status(state: ServiceState, wait: Duration) {
    if let Some(h) = STATUS.get() {
        let _ = h.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        });
    }
}

fn service_main(_args: Vec<OsString>) {
    let log = Log::service();
    log.say(&format!("sparepact-service {} starting", crate::VERSION));
    if let Err(e) = run(&log) {
        log.say(&format!("the service stopped: {e}"));
    }
    status(ServiceState::Stopped, Duration::ZERO);
}

fn run(log: &Log) -> Result<()> {
    let stop = Handle::valid(unsafe { CreateEventW(null(), 1, 0, null()) }, "CreateEventW")?;
    let _ = STOP.set(stop);
    let handler = |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            status(ServiceState::StopPending, Duration::from_secs(30));
            if let Some(stop) = STOP.get() {
                unsafe { SetEvent(stop.0) };
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let h = service_control_handler::register(SERVICE_NAME, handler).map_err(|e| format!("registering with Windows: {e}"))?;
    let _ = STATUS.set(h);
    // Running before the first start: Defender can hold a new agent ~50 s,
    // longer than Windows waits for a service to start.
    status(ServiceState::Running, Duration::ZERO);
    supervise(log, STOP.get().map_or(null_mut(), |s| s.0));
    log.say("stopped");
    Ok(())
}

/// The agent as started, and what has to outlive it.
struct Agent<'a> {
    started: Started,
    _profile: Profile<'a>,
}

fn supervise(log: &Log, stop: HANDLE) {
    let mut backoff = Backoff::default();
    loop {
        let begun = Instant::now();
        // The token outlives the profile loaded with it.
        let mut token = None;
        let code = match start_agent(log, &mut token) {
            Ok(agent) => {
                log.say(&format!("agent started, pid {}", agent.started.pid));
                let handles = [agent.started.process.0, stop];
                let r = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
                if r == WAIT_OBJECT_0 + 1 {
                    log.say("stopping: ending the agent");
                    if let Some(job) = &agent.started.job {
                        unsafe { TerminateJobObject(job.0, 1) };
                    }
                    unsafe { WaitForSingleObject(agent.started.process.0, 10_000) };
                    return;
                }
                let mut code = 0u32;
                unsafe { GetExitCodeProcess(agent.started.process.0, &mut code) };
                Some(code)
            }
            Err(e) => {
                log.say(&format!("couldn't start the agent: {e}"));
                None
            }
        };
        // Removed by Sparepact and done: uninstall (removed.rs). Either way
        // the agent isn't started again; the uninstaller stops this service,
        // or, if the request didn't check out, it waits for a stop.
        if code == Some(sparepact_protocol::uninstall::EXIT_REMOVED as u32) {
            match Params::load().and_then(|p| super::removed::handle(log, &p)) {
                Ok(()) => {}
                Err(e) => log.say(&format!("the removal wasn't carried out: {e}")),
            }
            unsafe { WaitForSingleObject(stop, INFINITE) };
            return;
        }
        let ran = begun.elapsed();
        let wait = backoff.after_exit(code, ran);
        if let Some(code) = code {
            log.say(&format!("agent exited with code {code} after {} s; starting it again in {} s", ran.as_secs(), wait.as_secs()));
        } else {
            log.say(&format!("trying again in {} s", wait.as_secs()));
        }
        if unsafe { WaitForSingleObject(stop, wait.as_millis() as u32) } == WAIT_OBJECT_0 {
            return;
        }
    }
}

fn start_agent<'a>(log: &Log, token: &'a mut Option<Handle>) -> Result<Agent<'a>> {
    let p = Params::load()?;
    let (domain, user) = account_of(&p.user_sid)?;
    let full = match launch::s4u_logon(&domain, &user) {
        Ok(t) => t,
        Err(e) if e.not_granted() => {
            log.say(&format!("{user} can't log on as a batch job: granting it"));
            launch::grant_batch_logon(&p.user_sid)?;
            launch::s4u_logon(&domain, &user).map_err(|e| e.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };
    let token = token.insert(launch::filter_token(&full)?);
    drop(full);
    let profile = Profile::load(token, &user)?;
    let env = env_block_with(&launch::environment(token)?, SUPERVISED_ENV, "1");
    // This service can uninstall on a removal (account-control-p3.md).
    let env = env_block_with(&env, sparepact_protocol::uninstall::HELPER_ENV, "1");
    let state = (!p.state_path.is_empty()).then_some(p.state_path.as_str());
    let line = command_line(&p.agent_path, &agent_args(state));
    let started = launch::start(token, &line, StartOptions { env: Some(&env), own_desktop: true, job: true, stdout: None })?;
    Ok(Agent { started, _profile: profile })
}
