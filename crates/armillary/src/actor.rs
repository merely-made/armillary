use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use crate::pool::Pool;

pub type Wake = Arc<dyn Fn() + Send + Sync>;

pub struct Emitter<U> {
    updates: Sender<U>,
    wake: Wake,
}

impl<U> Clone for Emitter<U> {
    fn clone(&self) -> Self {
        Self {
            updates: self.updates.clone(),
            wake: Arc::clone(&self.wake),
        }
    }
}

impl<U> Emitter<U> {
    pub fn emit(&self, update: U) {
        if self.updates.send(update).is_ok() {
            (self.wake)();
        }
    }
}

pub struct ActorHandle<C> {
    commands: Sender<C>,
    join: Option<JoinHandle<()>>,
    completion: Option<Mutex<Receiver<Result<(), ActorError>>>>,
    finished: Arc<AtomicBool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorError {
    Panicked,
    CompletionLost,
}

impl std::fmt::Display for ActorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Panicked => "actor panicked",
            Self::CompletionLost => "actor completion was lost",
        })
    }
}
impl std::error::Error for ActorError {}

impl<C> ActorHandle<C> {
    pub fn command(&self, command: C) -> bool {
        self.commands.send(command).is_ok()
    }

    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }

    pub fn join(mut self) -> Result<(), ActorError> {
        let thread = self.join.take();
        let completion = self
            .completion
            .take()
            .expect("actor owns completion receiver")
            .into_inner()
            .expect("completion receiver is never locked");
        drop(self);
        let result = completion.recv().unwrap_or(Err(ActorError::CompletionLost));
        if let Some(thread) = thread {
            if thread.join().is_err() {
                return Err(ActorError::Panicked);
            }
        }
        result
    }
}

impl<C> Drop for ActorHandle<C> {
    fn drop(&mut self) {
        let _ = self.join.take();
    }
}

pub fn spawn<C, U, F>(wake: Wake, run: F) -> (ActorHandle<C>, Receiver<U>)
where
    C: Send + 'static,
    U: Send + 'static,
    F: FnOnce(Receiver<C>, Emitter<U>) + Send + 'static,
{
    spawn_named("actor", wake, run)
}

pub fn spawn_named<C, U, F>(name: &'static str, wake: Wake, run: F) -> (ActorHandle<C>, Receiver<U>)
where
    C: Send + 'static,
    U: Send + 'static,
    F: FnOnce(Receiver<C>, Emitter<U>) + Send + 'static,
{
    let (command_tx, command_rx) = mpsc::channel::<C>();
    let (update_tx, update_rx) = mpsc::channel::<U>();
    let emitter = Emitter {
        updates: update_tx,
        wake,
    };
    let (completion_tx, completion_rx) = mpsc::channel();
    let finished = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&finished);
    let join = thread::spawn(move || {
        let result = run_with_lifecycle_span(name, command_rx, emitter, run);
        done.store(true, Ordering::Release);
        let _ = completion_tx.send(result);
    });
    (
        ActorHandle {
            commands: command_tx,
            join: Some(join),
            completion: Some(Mutex::new(completion_rx)),
            finished,
        },
        update_rx,
    )
}

fn run_with_lifecycle_span<C, U, F>(
    name: &'static str,
    commands: Receiver<C>,
    emitter: Emitter<U>,
    run: F,
) -> Result<(), ActorError>
where
    F: FnOnce(Receiver<C>, Emitter<U>),
{
    let span = tracing::info_span!(target: "armillary", "actor", actor = name);
    let _guard = span.enter();
    let start = Instant::now();
    tracing::info!(target: "armillary", actor = name, "actor started");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(commands, emitter)))
        .map_err(|_| ActorError::Panicked);
    if result.is_err() {
        tracing::error!(target: "armillary", actor = name, "actor panicked");
        return result;
    }
    tracing::info!(
        target: "armillary",
        actor = name,
        lifetime_ms = start.elapsed().as_millis() as u64,
        "actor finished",
    );
    result
}

pub fn spawn_on<C, U, F>(pool: &Pool, wake: Wake, run: F) -> (ActorHandle<C>, Receiver<U>)
where
    C: Send + 'static,
    U: Send + 'static,
    F: FnOnce(Receiver<C>, Emitter<U>) + Send + 'static,
{
    spawn_named_on(pool, "actor", wake, run)
}

pub fn spawn_named_on<C, U, F>(
    pool: &Pool,
    name: &'static str,
    wake: Wake,
    run: F,
) -> (ActorHandle<C>, Receiver<U>)
where
    C: Send + 'static,
    U: Send + 'static,
    F: FnOnce(Receiver<C>, Emitter<U>) + Send + 'static,
{
    let (command_tx, command_rx) = mpsc::channel::<C>();
    let (update_tx, update_rx) = mpsc::channel::<U>();
    let emitter = Emitter {
        updates: update_tx,
        wake,
    };
    let (completion_tx, completion_rx) = mpsc::channel();
    let finished = Arc::new(AtomicBool::new(false));
    let done = Arc::clone(&finished);
    pool.submit(Box::new(move || {
        let result = run_with_lifecycle_span(name, command_rx, emitter, run);
        done.store(true, Ordering::Release);
        let _ = completion_tx.send(result);
    }));
    (
        ActorHandle {
            commands: command_tx,
            join: None,
            completion: Some(Mutex::new(completion_rx)),
            finished,
        },
        update_rx,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const _: fn() = || {
        fn assert_send<T: Send>() {}
        assert_send::<ActorHandle<u32>>();
        fn assert_sync<T: Sync>() {}
        assert_sync::<ActorHandle<u32>>();
        assert_send::<Emitter<u32>>();
        assert_send::<Receiver<u32>>();
    };

    fn counting_wake() -> (Wake, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let inner = Arc::clone(&count);
        let wake: Wake = Arc::new(move || {
            inner.fetch_add(1, Ordering::SeqCst);
        });
        (wake, count)
    }

    #[test]
    fn actor_round_trips_commands_and_wakes_per_update() {
        let (wake, wakes) = counting_wake();

        let (handle, updates) = spawn::<u32, u32, _>(wake, |commands, out| {
            let mut total: u32 = 0;
            while let Ok(n) = commands.recv() {
                total += n;
                out.emit(total);
            }
        });

        assert!(handle.command(2));
        assert!(handle.command(3));
        handle.join().unwrap();

        let got: Vec<u32> = updates.iter().collect();
        assert_eq!(
            got,
            vec![2, 5],
            "updates reflect the running total, in order"
        );
        assert_eq!(
            wakes.load(Ordering::SeqCst),
            2,
            "each emit woke the kernel once"
        );
    }

    #[test]
    fn dropping_the_handle_stops_the_actor() {
        let (wake, _wakes) = counting_wake();
        let (handle, updates) = spawn::<(), u8, _>(wake, |commands, out| {
            out.emit(1);
            while commands.recv().is_ok() {}
            out.emit(2);
        });

        drop(handle);
        let got: Vec<u8> = updates.iter().collect();
        assert_eq!(
            got,
            vec![1, 2],
            "the actor ran to completion after the handle dropped"
        );
    }

    #[test]
    fn lifecycle_span_brackets_the_run_with_the_actor_name() {
        use std::sync::Mutex;
        use tracing::field::{Field, Visit};
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::{Context, SubscriberExt};

        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<(String, String)>>>);
        impl<S: tracing::Subscriber> Layer<S> for Captured {
            fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
                #[derive(Default)]
                struct V {
                    message: String,
                    actor: String,
                }
                impl Visit for V {
                    fn record_str(&mut self, field: &Field, value: &str) {
                        if field.name() == "actor" {
                            self.actor = value.to_string();
                        }
                    }
                    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                        match field.name() {
                            "message" => self.message = format!("{value:?}"),
                            "actor" if self.actor.is_empty() => self.actor = format!("{value:?}"),
                            _ => {}
                        }
                    }
                }
                let mut v = V::default();
                event.record(&mut v);
                self.0.lock().unwrap().push((v.message, v.actor));
            }
        }

        let captured = Captured::default();
        let subscriber = tracing_subscriber::registry().with(captured.clone());
        tracing::subscriber::set_global_default(subscriber)
            .expect("actor tests install one tracing subscriber");
        let (command_tx, command_rx) = mpsc::channel::<u32>();
        let (update_tx, _update_rx) = mpsc::channel::<u32>();
        let emitter = Emitter {
            updates: update_tx,
            wake: Arc::new(|| {}),
        };
        drop(command_tx);
        run_with_lifecycle_span("test_actor", command_rx, emitter, |commands, _out| {
            while commands.recv().is_ok() {}
        })
        .unwrap();

        let events = captured.0.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|(m, a)| m.contains("actor started") && a == "test_actor"),
            "a named start event fires: {events:?}",
        );
        assert!(
            events
                .iter()
                .any(|(m, a)| m.contains("actor finished") && a == "test_actor"),
            "a named finish event fires: {events:?}",
        );
    }
}
