use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

type Job = Box<dyn FnOnce() + Send + 'static>;

struct State {
    queue: VecDeque<Job>,
    idle: usize,
    starting: usize,
    closing: bool,
}

struct Inner {
    state: Mutex<State>,
    available: Condvar,
    workers: AtomicUsize,
}

struct Owner {
    inner: Arc<Inner>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closing = true;
        drop(state);
        self.inner.available.notify_all();
    }
}

#[derive(Clone)]
pub struct Pool {
    owner: Arc<Owner>,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    fn inner(&self) -> &Arc<Inner> {
        &self.owner.inner
    }

    pub fn new() -> Self {
        Self {
            owner: Arc::new(Owner {
                inner: Arc::new(Inner {
                    state: Mutex::new(State {
                        queue: VecDeque::new(),
                        idle: 0,
                        starting: 0,
                        closing: false,
                    }),
                    available: Condvar::new(),
                    workers: AtomicUsize::new(0),
                }),
            }),
        }
    }

    pub fn submit(&self, job: Job) {
        let mut state = self.inner().state.lock().unwrap();
        self.submit_locked(&mut state, job);
        drop(state);
        self.inner().available.notify_one();
    }

    fn submit_locked(&self, state: &mut State, job: Job) {
        state.queue.push_back(job);
        if state.queue.len() > state.idle + state.starting {
            state.starting += 1;
            self.spawn_worker();
        }
    }

    pub fn workers(&self) -> usize {
        self.inner().workers.load(Ordering::SeqCst)
    }

    fn spawn_worker(&self) {
        self.inner().workers.fetch_add(1, Ordering::SeqCst);
        let inner = Arc::clone(self.inner());
        thread::spawn(move || {
            let mut state = inner.state.lock().unwrap();
            state.starting -= 1;
            loop {
                if let Some(job) = state.queue.pop_front() {
                    drop(state);
                    job();
                    state = inner.state.lock().unwrap();
                } else if state.closing {
                    return;
                } else {
                    state.idle += 1;
                    state = inner.available.wait(state).unwrap();
                    state.idle -= 1;
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use super::*;

    const WAIT: Duration = Duration::from_secs(5);

    #[derive(Default)]
    struct Release(Arc<(Mutex<bool>, Condvar)>);

    impl Release {
        fn job(&self, id: usize, started: mpsc::Sender<usize>) -> Job {
            let gate = Arc::clone(&self.0);
            Box::new(move || {
                started.send(id).unwrap();
                let (lock, changed) = &*gate;
                drop(
                    changed
                        .wait_while(lock.lock().unwrap(), |open| !*open)
                        .unwrap(),
                );
            })
        }
    }

    impl Drop for Release {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }

    fn wait_until_idle(pool: &Pool, count: usize) {
        let deadline = Instant::now() + WAIT;
        while pool.inner().state.lock().unwrap().idle != count {
            assert!(Instant::now() < deadline, "workers did not become idle");
            thread::yield_now();
        }
    }

    fn warm(pool: &Pool) {
        let (done, completed) = mpsc::channel();
        pool.submit(Box::new(move || done.send(()).unwrap()));
        completed.recv_timeout(WAIT).unwrap();
        wait_until_idle(pool, 1);
    }

    #[test]
    fn queued_jobs_do_not_share_one_idle_reservation() {
        let pool = Pool::new();
        warm(&pool);
        let release = Release::default();
        let (started, observed) = mpsc::channel();
        {
            let mut state = pool.inner().state.lock().unwrap();
            pool.submit_locked(&mut state, release.job(0, started.clone()));
            pool.submit_locked(&mut state, release.job(1, started));
        }
        pool.inner().available.notify_all();
        let first = observed.recv_timeout(WAIT);
        let second = observed.recv_timeout(WAIT);
        drop(release);
        assert_ne!(
            first.unwrap(),
            second.expect("second job stranded behind a busy worker")
        );
        assert_eq!(pool.workers(), 2);
    }

    #[test]
    fn runs_all_jobs_and_grows_for_concurrency() {
        let pool = Pool::new();
        let release = Release::default();
        let (started, observed) = mpsc::channel();
        for id in 0..5 {
            pool.submit(release.job(id, started.clone()));
        }
        let results: Vec<_> = (0..5).map(|_| observed.recv_timeout(WAIT)).collect();
        drop(release);
        let mut ids: Vec<_> = results.into_iter().map(Result::unwrap).collect();
        ids.sort();
        assert_eq!(ids, vec![0, 1, 2, 3, 4]);
        assert_eq!(pool.workers(), 5);
    }

    #[test]
    fn reuses_a_worker_for_a_sequential_job() {
        let pool = Pool::new();
        warm(&pool);
        let (done, completed) = mpsc::channel();
        pool.submit(Box::new(move || done.send(()).unwrap()));
        completed.recv_timeout(WAIT).unwrap();
        assert_eq!(pool.workers(), 1, "the idle worker was reused");
    }

    #[test]
    fn last_drop_wakes_every_idle_worker_and_releases_shared_state() {
        let pool = Pool::new();
        let release = Release::default();
        let (started, observed) = mpsc::channel();
        for id in 0..8 {
            pool.submit(release.job(id, started.clone()));
        }
        let results: Vec<_> = (0..8).map(|_| observed.recv_timeout(WAIT)).collect();
        drop(release);
        for result in results {
            result.unwrap();
        }
        wait_until_idle(&pool, 8);
        let retained = Arc::downgrade(pool.inner());
        drop(pool);
        let deadline = Instant::now() + WAIT;
        while retained.upgrade().is_some() {
            assert!(
                Instant::now() < deadline,
                "worker retained shared pool state"
            );
            thread::yield_now();
        }
    }
}
