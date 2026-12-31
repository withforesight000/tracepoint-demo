use std::{
    collections::{HashMap as StdHashMap, HashSet, VecDeque},
    convert::TryFrom,
    fmt::Write as _,
    io::Read,
    mem, ptr,
};

use aya::{
    Btf, Ebpf,
    maps::{MapData, RingBuf, hash_map::HashMap as UserHashMap},
    programs::{Iter, ProgramError, TracePoint},
};
use tokio::io::unix::AsyncFd;

use tracepoint_demo_common::{
    EXEC_EVENTS_MAP, ExecEvent, PROC_FLAG_WATCH_CHILDREN, PROC_STATE_MAP, TaskRel, WATCH_PIDS_MAP,
};

use crate::usecase::{orchestration::tty::normalize_tty_name, port::ProcessSeedPort};

pub struct EbpfProcessSeedPort<'a> {
    ebpf: &'a mut Ebpf,
}

impl<'a> EbpfProcessSeedPort<'a> {
    pub fn new(ebpf: &'a mut Ebpf) -> Self {
        Self { ebpf }
    }
}

impl ProcessSeedPort for EbpfProcessSeedPort<'_> {
    fn seed_from_task_iter(
        &mut self,
        pid_roots: &[u32],
        tty_filters: &HashSet<String>,
        watch_flags: u32,
    ) -> anyhow::Result<Vec<u32>> {
        seed_proc_state_from_task_iter(self.ebpf, pid_roots, tty_filters, watch_flags)
    }

    fn seed_direct(&mut self, pids: &[u32], flags: u32) -> anyhow::Result<()> {
        seed_proc_state_direct(self.ebpf, pids, flags)
    }
}

pub fn cstr_from_u8(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

pub fn cstr_from_u8_escaped(bytes: &[u8]) -> String {
    let len = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    let mut out = String::new();

    for &byte in &bytes[..len] {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(byte as char),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }

    out
}

pub fn drain_exec_events<TEvent, TInvalid>(
    ring: &mut RingBuf<MapData>,
    mut on_event: TEvent,
    mut on_invalid_size: TInvalid,
) where
    TEvent: FnMut(ExecEvent),
    TInvalid: FnMut(usize, usize),
{
    let expected_size = mem::size_of::<ExecEvent>();

    while let Some(item) = ring.next() {
        let bytes = &item;
        if bytes.len() != expected_size {
            on_invalid_size(bytes.len(), expected_size);
            continue;
        }

        let event: ExecEvent = unsafe { *(bytes.as_ptr() as *const ExecEvent) };
        on_event(event);
    }
}

fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        log::debug!("remove limit on locked memory failed, ret is: {ret}");
    }
}

pub fn attach_tracepoint_programs(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    load_tracepoint_programs(ebpf)?;

    {
        let program: &mut TracePoint = ebpf
            .program_mut("tracepoint_demo")
            .ok_or_else(|| anyhow::anyhow!("program not found"))?
            .try_into()?;
        program.attach("syscalls", "sys_enter_execve")?;
    }

    {
        let fork: &mut TracePoint = ebpf.program_mut("on_fork").unwrap().try_into()?;
        fork.attach("sched", "sched_process_fork")?;
    }

    {
        let exit: &mut TracePoint = ebpf.program_mut("on_exit").unwrap().try_into()?;
        exit.attach("sched", "sched_process_exit")?;
    }

    Ok(())
}

/// Load the tracepoint, fork, exit, and iter programs without attaching them.
/// Useful for verifier smoke tests that should fail before any live attachment.
pub fn load_tracepoint_programs(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    {
        let program: &mut TracePoint = ebpf
            .program_mut("tracepoint_demo")
            .ok_or_else(|| anyhow::anyhow!("program not found"))?
            .try_into()?;
        program.load()?;
    }

    {
        let fork: &mut TracePoint = ebpf.program_mut("on_fork").unwrap().try_into()?;
        fork.load()?;
    }

    {
        let exit: &mut TracePoint = ebpf.program_mut("on_exit").unwrap().try_into()?;
        exit.load()?;
    }

    ensure_task_iter_program_loaded(ebpf)?;
    Ok(())
}

pub fn load_embedded_tracepoint_demo_ebpf() -> anyhow::Result<Ebpf> {
    bump_memlock_rlimit();

    // Runtime path:
    // - `load_embedded_tracepoint_demo_ebpf()` runs when the daemon starts.
    // - It does not read the eBPF object from disk itself.
    //
    // Compile-time path:
    // 1. `build.rs` compiles `tracepoint-demo-ebpf` and writes the resulting object into this
    //    package's `OUT_DIR`.
    // 2. `env!("OUT_DIR")` is expanded by `rustc` while compiling `tracepoint-demo`.
    // 3. `include_bytes_aligned!(...)` is a macro, and `rustc` expands it during compilation.
    //    It reads that generated object file at that time and bakes its bytes into the userspace
    //    ELF as a `&'static [u8]`.
    //
    // By the time this function runs, the only remaining work is to hand that embedded byte slice
    // to `Ebpf::load(...)`.
    let ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/tracepoint-demo"
    )))?;
    Ok(ebpf)
}

pub fn load_tracepoint_demo_ebpf() -> anyhow::Result<Ebpf> {
    let mut ebpf = load_embedded_tracepoint_demo_ebpf()?;
    attach_tracepoint_programs(&mut ebpf)?;
    Ok(ebpf)
}

pub fn ensure_task_iter_program_loaded(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let btf = Btf::from_sys_fs()?;
    let program: &mut Iter = ebpf.program_mut("iter_tasks").unwrap().try_into()?;
    if let Err(err) = program.load("task", &btf)
        && !matches!(err, ProgramError::AlreadyLoaded)
    {
        return Err(err.into());
    }
    Ok(())
}

pub fn seed_proc_state_from_task_iter(
    ebpf: &mut Ebpf,
    pid_roots: &[u32],
    tty_filters: &HashSet<String>,
    watch_flags: u32,
) -> anyhow::Result<Vec<u32>> {
    // structure of buf: [TaskRel][TaskRel]...
    let mut buf = Vec::new();
    {
        let program: &mut Iter = ebpf.program_mut("iter_tasks").unwrap().try_into()?;
        let link_id = program.attach()?;
        let link = program.take_link(link_id)?;
        let mut file = link.into_file()?;

        file.read_to_end(&mut buf)?;
    }

    let pid_roots_set: HashSet<u32> = pid_roots.iter().copied().collect();
    let mut root_flags = StdHashMap::new();
    let mut children: StdHashMap<u32, Vec<u32>> = StdHashMap::new();
    let mut pid_tty: StdHashMap<u32, String> = StdHashMap::new();
    let (records, _) = buf.as_chunks::<{ mem::size_of::<TaskRel>() }>();
    for chunk in records {
        let rel: TaskRel = unsafe { ptr::read_unaligned(chunk.as_ptr() as *const TaskRel) };
        if pid_roots_set.contains(&rel.pid) {
            root_flags.entry(rel.pid).or_insert(watch_flags);
        }
        children.entry(rel.ppid).or_default().push(rel.pid);
        let tty_name = cstr_from_u8(&rel.tty_name);
        if !tty_name.is_empty() {
            let normalized = normalize_tty_name(&tty_name);
            if !normalized.is_empty() {
                pid_tty.insert(rel.pid, normalized);
            }
        }
    }

    let mut proc_state: UserHashMap<_, u32, u32> = UserHashMap::try_from(
        ebpf.map_mut(PROC_STATE_MAP)
            .ok_or_else(|| anyhow::anyhow!("map not found"))?,
    )?;

    if !tty_filters.is_empty() {
        for (pid, tty_name) in pid_tty {
            if tty_filters.contains(&tty_name) {
                root_flags.entry(pid).or_insert(watch_flags);
            }
        }
    }

    if root_flags.is_empty() {
        return Ok(Vec::new());
    }

    let mut seeded_roots = Vec::new();
    for (&root_pid, &flags) in &root_flags {
        proc_state.insert(root_pid, flags, 0)?;
        seeded_roots.push(root_pid);

        if (flags & PROC_FLAG_WATCH_CHILDREN) == 0 {
            continue;
        }

        let mut q = VecDeque::new();
        let mut seen = HashSet::new();
        q.push_back(root_pid);
        seen.insert(root_pid);

        while let Some(ppid) = q.pop_front() {
            if let Some(children) = children.get(&ppid) {
                for &cpid in children {
                    if seen.insert(cpid) {
                        proc_state.insert(cpid, flags, 0)?;
                        q.push_back(cpid);
                    }
                }
            }
        }
    }

    seeded_roots.sort_unstable();
    Ok(seeded_roots)
}

pub fn seed_proc_state_direct(ebpf: &mut Ebpf, pids: &[u32], flags: u32) -> anyhow::Result<()> {
    if pids.is_empty() {
        return Ok(());
    }

    let mut proc_state: UserHashMap<_, u32, u32> = UserHashMap::try_from(
        ebpf.map_mut(PROC_STATE_MAP)
            .ok_or_else(|| anyhow::anyhow!("map not found"))?,
    )?;

    for pid in pids {
        if let Err(err) = proc_state.insert(*pid, flags, 0) {
            return Err(anyhow::anyhow!(
                "failed to seed PROC_STATE for pid {}: {err}",
                pid
            ));
        }
    }

    Ok(())
}

/// Owns the ring and its readiness registration together, without exposing the inner `AsyncFd`.
///
/// Callers cannot replace the registered map through a mutable reference:
/// ```compile_fail
/// use tracepoint_demo::gateway::ebpf::AsyncExecRing;
/// fn replaceable_inner(ring: &mut AsyncExecRing) {
///     let _ = ring.inner.get_mut();
/// }
/// ```
pub struct AsyncExecRing {
    inner: AsyncFd<RingBuf<MapData>>,
}

impl AsyncExecRing {
    pub fn from_ebpf(ebpf: &mut Ebpf) -> anyhow::Result<Self> {
        let ring = RingBuf::try_from(
            ebpf.take_map(EXEC_EVENTS_MAP)
                .ok_or_else(|| anyhow::anyhow!("map not found"))?,
        )?;
        // SAFETY: RingBuf<MapData> owns its map FD and always returns that same FD.
        // This wrapper never exposes its AsyncFd or RingBuf; draining only advances
        // the consumer, and AsyncFd deregisters before dropping the owned ring.
        let inner = unsafe { AsyncFd::register(ring) }.map_err(std::io::Error::from)?;
        Ok(Self { inner })
    }

    pub async fn drain_ready<TEvent, TInvalid>(
        &mut self,
        on_event: TEvent,
        on_invalid_size: TInvalid,
    ) -> std::io::Result<()>
    where
        TEvent: FnMut(ExecEvent),
        TInvalid: FnMut(usize, usize),
    {
        let mut guard = self.inner.readable_mut().await?;
        drain_exec_events(guard.get_inner_mut(), on_event, on_invalid_size);
        guard.clear_ready();
        Ok(())
    }
}

type WatchPidsAndRing = (UserHashMap<MapData, u32, u32>, AsyncExecRing);

pub fn build_watch_pids_and_ring(
    ebpf: &mut Ebpf,
    watched_roots: &StdHashMap<u32, u32>,
) -> anyhow::Result<WatchPidsAndRing> {
    let map = ebpf
        .take_map(WATCH_PIDS_MAP)
        .ok_or_else(|| anyhow::anyhow!("map not found"))?;
    let mut watch_pids: UserHashMap<_, u32, u32> = UserHashMap::try_from(map)?;
    for (&pid, &flags) in watched_roots {
        watch_pids.insert(pid, flags, 0)?;
    }

    let async_ring = AsyncExecRing::from_ebpf(ebpf)?;

    Ok((watch_pids, async_ring))
}

pub fn build_watch_pids(
    ebpf: &mut Ebpf,
    watched_roots: &StdHashMap<u32, u32>,
) -> anyhow::Result<UserHashMap<MapData, u32, u32>> {
    let map = ebpf
        .take_map(WATCH_PIDS_MAP)
        .ok_or_else(|| anyhow::anyhow!("map not found"))?;
    let mut watch_pids: UserHashMap<_, u32, u32> = UserHashMap::try_from(map)?;
    for (&pid, &flags) in watched_roots {
        watch_pids.insert(pid, flags, 0)?;
    }

    Ok(watch_pids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cstr_from_u8_ends_at_nul() {
        let bytes = b"hello\0world";
        assert_eq!(cstr_from_u8(bytes), "hello");
    }

    #[test]
    fn cstr_from_u8_returns_full_string_no_nul() {
        let bytes = b"foobar";
        assert_eq!(cstr_from_u8(bytes), "foobar");
    }

    #[test]
    fn cstr_from_u8_escaped_preserves_printable_ascii() {
        let bytes = b"uname -sm\0tail";
        assert_eq!(cstr_from_u8_escaped(bytes), "uname -sm");
    }

    #[test]
    fn cstr_from_u8_escaped_escapes_quotes_backslashes_and_binary_bytes() {
        let bytes = b"bad\"\\\\\n\t\xff\0";
        assert_eq!(cstr_from_u8_escaped(bytes), "bad\\\"\\\\\\\\\\n\\t\\xff");
    }
}
