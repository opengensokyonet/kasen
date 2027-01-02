//! One worker per test operation. The future never joins a running thread.
use nitori_runtime::{SpawnBlocking, TaskJoinError};
use std::{
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::{Duration, Instant},
};

/// A test spawner that starts one thread per operation.
#[derive(Clone, Default)]
pub struct Thread(Arc<AtomicUsize>);

impl Thread {
    /// The number of operations submitted through this spawner and its clones.
    pub fn submitted(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

enum State<T> {
    Waiting(Option<Waker>),
    Finished(Result<T, TaskJoinError>),
    Closed,
}

/// A future that receives the result of a worker thread.
pub struct Job<T>(Arc<Mutex<State<T>>>);
impl<T> Future for Job<T> {
    type Output = Result<T, TaskJoinError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let waker = cx.waker().clone();
        let mut state = self.0.lock().unwrap();
        let previous = std::mem::replace(&mut *state, State::Closed);
        match previous {
            State::Waiting(old) => {
                *state = State::Waiting(Some(waker));
                drop(state);
                drop(old);
                Poll::Pending
            }
            State::Finished(result) => Poll::Ready(result),
            State::Closed => panic!("job polled after completion"),
        }
    }
}

impl<T> Drop for Job<T> {
    fn drop(&mut self) {
        let previous = std::mem::replace(&mut *self.0.lock().unwrap(), State::Closed);
        drop(previous);
    }
}

impl SpawnBlocking for Thread {
    type Blocking<T: Send + 'static> = Job<T>;
    fn spawn_blocking<F, T>(&self, work: F) -> Job<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.0.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(Mutex::new(State::Waiting(None)));
        let job = Job(Arc::clone(&state));
        let caller = thread::current().id();
        thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_ne!(caller, thread::current().id());
                work()
            }))
            .map_err(|_| TaskJoinError::Panicked);
            let previous = std::mem::replace(&mut *state.lock().unwrap(), State::Finished(result));
            if let State::Waiting(Some(waker)) = previous {
                waker.wake();
            }
        });
        job
    }
}

struct Signal(mpsc::Sender<()>);
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        let _ = self.0.send(());
    }
}

/// Poll the future to completion, failing if the worker misses the deadline.
pub fn wait<T>(future: impl Future<Output = T>) -> T {
    let (tx, rx) = mpsc::channel();
    let waker = Waker::from(Arc::new(Signal(tx)));
    let mut task = pin!(future);
    let start = Instant::now();
    loop {
        if let Poll::Ready(result) = task.as_mut().poll(&mut Context::from_waker(&waker)) {
            return result;
        }
        rx.recv_timeout(Duration::from_secs(15).saturating_sub(start.elapsed()))
            .expect("verification worker did not deliver a result");
    }
}
