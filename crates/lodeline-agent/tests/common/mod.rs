//! Shared test fixtures.

#![allow(dead_code)]

pub use lodeline_agent::test_support::*;

pub fn policy_for_paths(paths: &[&str], tier: &str) -> String {
    let id = format!("test-target-{}", uuid::Uuid::new_v4().simple());
    let mut yaml = String::new();
    yaml.push_str("version: 1\n");
    yaml.push_str("targets:\n");
    yaml.push_str(&format!("  - id: {id}\n"));
    yaml.push_str("    description: integration-test target\n");
    yaml.push_str(&format!("    tier: {tier}\n"));
    yaml.push_str("    platform: any\n");
    yaml.push_str("    paths:\n");
    for p in paths {
        // Single-quoted so backslashes (Windows paths) aren't treated as YAML
        // escapes. (Temp paths never contain `'`.)
        yaml.push_str(&format!("      - '{p}'\n"));
    }
    yaml.push_str("    recursive: false\n");
    yaml.push_str("    follow_symlinks: false\n");
    yaml
}

/// Wait budget for OS-watcher-driven (`wait_for_event` and equivalent poll
/// loops) assertions. `wait_for_event` returns as soon as the event arrives, so
/// a generous budget is free on success and only bounds the *failure* deadline.
/// OS watcher delivery (FSEvents, inotify) lags badly under the heavy
/// cross-process parallelism of `cargo test --workspace` (issues #25, #66), so
/// keep ample headroom — and let a loaded host raise it further without a
/// rebuild via `LODELINE_TEST_FS_TIMEOUT_SECS`.
pub fn fs_event_timeout() -> std::time::Duration {
    let base = if cfg!(target_os = "macos") { 30 } else { 15 };
    let secs = std::env::var("LODELINE_TEST_FS_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(base);
    std::time::Duration::from_secs(secs)
}

/// Bound for waits on a child process or a channel event. Generous, since it only
/// bounds the failure: a wait that succeeds returns as soon as the thing arrives.
pub const WAIT_BOUND: std::time::Duration = std::time::Duration::from_secs(60);

fn drain<R: std::io::Read + Send + 'static>(
    pipe: Option<R>,
) -> Option<std::thread::JoinHandle<Vec<u8>>> {
    pipe.map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    })
}

fn collect(reader: Option<std::thread::JoinHandle<Vec<u8>>>) -> Vec<u8> {
    reader.map(|r| r.join().unwrap()).unwrap_or_default()
}

/// `wait_with_output` with a deadline. Closes the child's stdin first, as
/// `wait_with_output` does. On timeout the child is killed and reaped, then the
/// test panics naming `what`.
pub fn wait_bounded(
    mut child: std::process::Child,
    bound: std::time::Duration,
    what: &str,
) -> std::process::Output {
    drop(child.stdin.take());
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let started = std::time::Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if started.elapsed() > bound {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what}: still running after {bound:?}, killed");
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    std::process::Output {
        status,
        stdout: collect(stdout),
        stderr: collect(stderr),
    }
}

/// `recv` with a deadline, failing by name when nothing arrives or the sender is gone.
pub async fn recv_bounded<T>(
    rx: &mut tokio::sync::mpsc::Receiver<T>,
    bound: std::time::Duration,
    what: &str,
) -> T {
    tokio::time::timeout(bound, rx.recv())
        .await
        .unwrap_or_else(|_| panic!("{what}: nothing within {bound:?}"))
        .unwrap_or_else(|| panic!("{what}: channel closed"))
}

/// Where a bounded test is, for the failure message when it is cut off.
pub struct Steps {
    step: std::sync::Mutex<&'static str>,
    context: std::sync::Mutex<Option<Box<dyn Fn() -> String + Send>>>,
    last: std::sync::Mutex<String>,
    born: std::time::Instant,
    /// Milliseconds since `born` of the last heartbeat tick, plus one; zero
    /// means no tick yet.
    beat: std::sync::atomic::AtomicU64,
    runtime: std::sync::Mutex<Option<tokio::runtime::Handle>>,
}

impl Default for Steps {
    fn default() -> Self {
        Self {
            step: Default::default(),
            context: Default::default(),
            last: Default::default(),
            born: std::time::Instant::now(),
            beat: Default::default(),
            runtime: Default::default(),
        }
    }
}

impl Steps {
    /// Name the step the test is about to run, and keep a snapshot of the
    /// context, so the message still has it after the test's temp dir is gone.
    pub fn at(&self, step: &'static str) {
        *self.step.lock().unwrap() = step;
        self.refresh();
    }

    /// Text added to the failure message, for example the events seen so far.
    /// An empty text means the source is gone; the last non-empty one is kept.
    pub fn context(&self, f: impl Fn() -> String + Send + 'static) {
        *self.context.lock().unwrap() = Some(Box::new(f));
        self.refresh();
    }

    fn fresh(&self) -> String {
        let context = self.context.lock().unwrap();
        context.as_ref().map(|f| f()).unwrap_or_default()
    }

    fn refresh(&self) {
        let text = self.fresh();
        if !text.is_empty() {
            *self.last.lock().unwrap() = text;
        }
    }

    /// Tick every second on the test's runtime. A stale tick at the bound
    /// means the workers were starved; a fresh one means the `block_on` thread
    /// sat in a synchronous call or a future was slow.
    fn start_heartbeat(self: &std::sync::Arc<Self>, handle: tokio::runtime::Handle) {
        *self.runtime.lock().unwrap() = Some(handle.clone());
        let steps = self.clone();
        handle.spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                tick.tick().await;
                let ms = steps.born.elapsed().as_millis() as u64;
                steps
                    .beat
                    .store(ms + 1, std::sync::atomic::Ordering::Relaxed);
            }
        });
    }

    fn runtime_line(&self) -> String {
        let beat = self.beat.load(std::sync::atomic::Ordering::Relaxed);
        let heartbeat = if beat == 0 {
            "heartbeat never ticked".to_string()
        } else {
            let age_ms = (self.born.elapsed().as_millis() as u64).saturating_sub(beat - 1);
            format!("heartbeat last ticked {:.1}s ago", age_ms as f64 / 1000.0)
        };
        let runtime = self.runtime.lock().unwrap();
        match runtime.as_ref() {
            Some(handle) => {
                let metrics = handle.metrics();
                format!(
                    "{heartbeat}, runtime: {} workers, {} alive tasks",
                    metrics.num_workers(),
                    metrics.num_alive_tasks()
                )
            }
            None => heartbeat,
        }
    }

    fn describe(&self) -> String {
        let step = *self.step.lock().unwrap();
        let mut extra = self.fresh();
        if extra.is_empty() {
            extra = self.last.lock().unwrap().clone();
        }
        format!("stuck at step {step:?}. {extra} ({})", self.runtime_line())
    }
}

/// Run an async test body on its own thread and runtime, and fail by name when
/// the body, or the runtime shutdown after it, takes longer than `bound`. The
/// bound is enforced from outside, so a blocking call or a runtime drop that
/// waits on a native watcher thread cannot hold the test past it. On timeout the
/// worker thread is left behind and the test process ends when the tests finish.
pub fn run_bounded<F, Fut>(name: &str, bound: std::time::Duration, body: F)
where
    F: FnOnce(std::sync::Arc<Steps>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()>,
{
    let steps = std::sync::Arc::new(Steps::default());
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_steps = steps.clone();
    std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .unwrap();
            worker_steps.start_heartbeat(rt.handle().clone());
            rt.block_on(body(worker_steps.clone()));
            worker_steps.at("runtime drop");
            drop(rt);
        }));
        let _ = tx.send(outcome);
    });
    match rx.recv_timeout(bound) {
        Ok(Ok(())) => {}
        Ok(Err(panic)) => {
            eprintln!("{name}: failed, {}", steps.describe());
            std::panic::resume_unwind(panic)
        }
        Err(_) => panic!(
            "{name}: not finished within {bound:?}, {}",
            steps.describe()
        ),
    }
}

/// Outer bound for one bounded test: well under the 40 minute job limit, and
/// over the sum of the step bounds of the longest test (the reload tests, about
/// 370 seconds if every step ran to its own bound).
pub const TEST_BOUND: std::time::Duration = std::time::Duration::from_secs(600);

/// The `file_change` count and the kinds of the last few events in `events_dir`,
/// for the message of a test that was cut off.
pub fn events_seen(events_dir: &std::path::Path) -> String {
    let mut kinds = Vec::new();
    let mut changes = 0;
    if let Ok(entries) = std::fs::read_dir(events_dir) {
        let mut files: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        for file in files {
            for line in std::fs::read_to_string(file).unwrap_or_default().lines() {
                let Ok(event) = serde_json::from_str::<serde_json::Value>(line) else {
                    continue;
                };
                let kind = event["evidence"]["kind"]
                    .as_str()
                    .unwrap_or("?")
                    .to_string();
                if kind == "file_change" {
                    changes += 1;
                }
                kinds.push(kind);
            }
        }
    }
    let tail = kinds.len().saturating_sub(5);
    format!(
        "{changes} file_change events, {} events in all, last kinds {:?}",
        kinds.len(),
        &kinds[tail..]
    )
}

/// Start the agent with the await bounded: `start` waits on the control IPC and
/// the settle delay, so a wedged start fails by name instead of at the job limit.
pub async fn start_bounded(steps: &Steps, builder: TestAgentBuilder) -> TestAgent {
    steps.at("start the agent");
    let agent = tokio::time::timeout(WAIT_BOUND, builder.start())
        .await
        .unwrap_or_else(|_| panic!("the agent did not start within {WAIT_BOUND:?}"));
    let events_dir = agent.events_dir.clone();
    steps.context(move || {
        if events_dir.is_dir() {
            events_seen(&events_dir)
        } else {
            String::new()
        }
    });
    agent
}

/// Abort the agent task and wait, bounded, for it to end. Each part that can
/// block is its own step: signal, join, read the events. The caller drops the
/// agent afterwards, which removes the agent dir; that is the last step before
/// the runtime drop, named "remove the agent dir".
/// The events summary is snapshotted here, before the temp dir goes.
pub async fn stop_bounded(steps: &Steps, agent: &mut TestAgent) {
    steps.at("signal the agent");
    agent.join.abort();
    steps.at("join the agent");
    let ended = tokio::time::timeout(WAIT_BOUND, &mut agent.join).await;
    steps.at("read the events");
    let seen = events_seen(&agent.events_dir);
    steps.context({
        let seen = seen.clone();
        move || seen.clone()
    });
    assert!(
        ended.is_ok(),
        "the agent task did not end within {WAIT_BOUND:?}. {seen}"
    );
    steps.at("remove the agent dir");
}
