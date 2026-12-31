use aya::Ebpf;
use tokio::{select, signal, sync::mpsc};

use crate::{
    gateway::ebpf::AsyncExecRing,
    infra::presentation::output::{
        ConsoleStatusReporter, print_exec_event, print_invalid_exec_event_size,
        print_shutdown_message, print_startup_notice,
    },
    infra::presentation::runtime_updates::handle_runtime_update_with_state,
    usecase::{
        orchestration::state::{AppState, StartupWatchPidGroup},
        port::RuntimeUpdate,
    },
};

pub struct RuntimeLoopConfig<'a> {
    pub startup_watch_pid_groups: &'a [StartupWatchPidGroup],
    pub watch_children: bool,
    pub all_container_processes: bool,
    pub all_systemd_processes: bool,
    pub has_monitors: bool,
}

pub async fn run(
    ebpf: &mut Ebpf,
    state: &mut AppState,
    update_rx: &mut mpsc::UnboundedReceiver<RuntimeUpdate>,
    config: RuntimeLoopConfig<'_>,
) -> anyhow::Result<()> {
    let mut reporter = ConsoleStatusReporter;

    print_startup_notice(
        config.startup_watch_pid_groups,
        config.watch_children,
        config.all_container_processes,
        config.all_systemd_processes,
    );

    let mut async_ring = AsyncExecRing::from_ebpf(ebpf)?;

    if !config.has_monitors {
        return run_plain_event_loop(&mut async_ring).await;
    }

    loop {
        select! {
            res = async_ring.drain_ready(|event| print_exec_event(&event), print_invalid_exec_event_size) => {
                res?;
            }

            maybe_update = update_rx.recv() => {
                if !handle_runtime_update_with_state(ebpf, state, maybe_update, &mut reporter).await? {
                    break;
                }
            }

            _ = signal::ctrl_c() => {
                print_shutdown_message();
                break;
            }
        }
    }

    Ok(())
}

async fn run_plain_event_loop(async_ring: &mut AsyncExecRing) -> anyhow::Result<()> {
    loop {
        select! {
            res = async_ring.drain_ready(|event| print_exec_event(&event), print_invalid_exec_event_size) => {
                res?;
            }

            _ = signal::ctrl_c() => {
                print_shutdown_message();
                break;
            }
        }
    }

    Ok(())
}
