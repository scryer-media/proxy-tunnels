//! Wakes of stream tasks, held back while a pass has the stack's lock.
//!
//! smoltcp wakes a socket's task from inside `Interface::poll`, which runs
//! under the stack's lock. A task woken there starts on another thread and
//! runs straight into that lock. So a stream does not hand smoltcp its task's
//! waker: it hands it a [`StreamWake`], which passes a wake on at once outside
//! a pass, and during one keeps it until the pass has let the lock go.

use std::sync::{Arc, Mutex};
use std::task::{Wake, Waker};

/// The wakes one stack's passes hold back.
#[derive(Default)]
pub(crate) struct DeferredWakes {
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    /// Whether a pass is running.
    passing: bool,
    /// The wakes that pass raised so far.
    wakers: Vec<Waker>,
}

impl DeferredWakes {
    /// Hold wakes back from here until [`Self::finish`].
    pub(crate) fn begin(&self) {
        self.held
            .lock()
            .expect("deferred wakes lock poisoned")
            .passing = true;
    }

    /// Deliver every wake held back since [`Self::begin`]. `spare` is empty
    /// on entry and on return; it only lends its allocation.
    pub(crate) fn finish(&self, spare: &mut Vec<Waker>) {
        {
            let mut held = self.held.lock().expect("deferred wakes lock poisoned");
            held.passing = false;
            std::mem::swap(&mut held.wakers, spare);
        }
        for waker in spare.drain(..) {
            waker.wake();
        }
    }

    /// Wake `waker` now, or after the running pass.
    fn deliver(&self, waker: Waker) {
        {
            let mut held = self.held.lock().expect("deferred wakes lock poisoned");
            if held.passing {
                held.wakers.push(waker);
                return;
            }
        }
        waker.wake();
    }
}

/// What a [`StreamWake`]'s waker points at.
struct Target {
    /// The task that last waited on this direction of the stream.
    task: Mutex<Option<Waker>>,
    wakes: Arc<DeferredWakes>,
}

impl Wake for Target {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let task = self
            .task
            .lock()
            .expect("stream waker lock poisoned")
            .clone();
        if let Some(task) = task {
            self.wakes.deliver(task);
        }
    }
}

/// One direction of a stream's waker: the one its socket is given for the
/// stream's whole life, aimed at whichever task waits on it now.
pub(crate) struct StreamWake {
    target: Arc<Target>,
    waker: Waker,
}

impl StreamWake {
    pub(crate) fn new(wakes: &Arc<DeferredWakes>) -> Self {
        let target = Arc::new(Target {
            task: Mutex::new(None),
            wakes: Arc::clone(wakes),
        });
        Self {
            waker: Waker::from(Arc::clone(&target)),
            target,
        }
    }

    /// Aim this at the waiting task, and return the waker to register on the
    /// socket.
    pub(crate) fn aim(&self, task: &Waker) -> &Waker {
        let mut held = self.target.task.lock().expect("stream waker lock poisoned");
        if !held.as_ref().is_some_and(|held| held.will_wake(task)) {
            *held = Some(task.clone());
        }
        &self.waker
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A task waker that counts its wakes.
    #[derive(Default)]
    pub(crate) struct Counted(AtomicUsize);

    impl Counted {
        pub(crate) fn pair() -> (Arc<Self>, Waker) {
            let counted = Arc::new(Self::default());
            (Arc::clone(&counted), Waker::from(counted))
        }

        pub(crate) fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    impl Wake for Counted {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn outside_a_pass_a_wake_goes_straight_through() {
        let wakes = Arc::new(DeferredWakes::default());
        let stream = StreamWake::new(&wakes);
        let (counted, task) = Counted::pair();
        stream.aim(&task).wake_by_ref();
        assert_eq!(counted.count(), 1);
    }

    #[test]
    fn a_pass_holds_its_wakes_until_it_finishes() {
        let wakes = Arc::new(DeferredWakes::default());
        let (first, second) = (StreamWake::new(&wakes), StreamWake::new(&wakes));
        let (first_count, first_task) = Counted::pair();
        let (second_count, second_task) = Counted::pair();
        let mut spare = Vec::new();

        wakes.begin();
        first.aim(&first_task).wake_by_ref();
        second.aim(&second_task).wake_by_ref();
        assert_eq!((first_count.count(), second_count.count()), (0, 0));
        wakes.finish(&mut spare);
        assert_eq!((first_count.count(), second_count.count()), (1, 1));
        assert!(spare.is_empty());

        // The pass is over: nothing is held any more, and nothing repeats.
        first.aim(&first_task).wake_by_ref();
        assert_eq!(first_count.count(), 2);
        wakes.begin();
        wakes.finish(&mut spare);
        assert_eq!((first_count.count(), second_count.count()), (2, 1));
    }

    #[test]
    fn a_wake_reaches_the_task_that_waited_last() {
        let wakes = Arc::new(DeferredWakes::default());
        let stream = StreamWake::new(&wakes);
        let (old_count, old_task) = Counted::pair();
        let (new_count, new_task) = Counted::pair();
        let registered = stream.aim(&old_task).clone();
        assert!(
            stream.aim(&new_task).will_wake(&registered),
            "the socket keeps one waker"
        );
        registered.wake();
        assert_eq!((old_count.count(), new_count.count()), (0, 1));
    }

    #[test]
    fn a_wake_before_any_task_waited_does_nothing() {
        let wakes = Arc::new(DeferredWakes::default());
        let stream = StreamWake::new(&wakes);
        let mut spare = Vec::new();
        stream.waker.wake_by_ref();
        wakes.begin();
        stream.waker.wake_by_ref();
        wakes.finish(&mut spare);
        assert!(spare.is_empty());
    }
}
