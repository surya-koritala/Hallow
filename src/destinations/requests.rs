//! How many requests a destination gets at a time, and how much may wait for them.

use super::router::BUSY_AFTER;
use crate::destinations::DestinationConfig;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The first number and the largest, if the settings leave it to Hallow.
const FEWEST: usize = 8;
const MOST: usize = 512;
/// A set number may not be larger.
const MOST_SET: usize = 128;

/// The number goes up when all places were taken and the answers do not take longer, as TCP does it.
/// What may wait grows with it, so that each request can be full.
#[derive(Debug)]
pub(super) struct Requests {
    pub(super) places: Arc<Semaphore>,
    /// Batches that may come in before there is a place for them.
    pub(super) slots: Arc<Semaphore>,
    /// Bytes that may wait or be on their way.
    pub(super) bytes: Arc<Semaphore>,
    at_once: AtomicUsize,
    fewest: usize,
    most: usize,
    room: Room,
    /// All places were taken at some time since the last look.
    was_full: AtomicBool,
    seen: Mutex<Seen>,
}

/// The bytes that may wait: some for each request, and some for the next ones.
#[derive(Debug, Clone, Copy)]
struct Room {
    each: usize,
    waiting: usize,
    most: usize,
}

impl Room {
    fn at(self, at_once: usize) -> usize {
        (self.waiting + at_once.saturating_mul(self.each)).min(self.most)
    }
}

#[derive(Debug, Default)]
struct Seen {
    /// Answers since the last look, and how long all of them took together.
    answers: usize,
    took: Duration,
    refused: usize,
    /// Requests that went out before the last change. Their answers say nothing about it.
    from_before: usize,
    /// How long an answer takes without too many requests.
    usual: Option<Duration>,
    /// How long answers took before the number went down.
    before_less: Option<Duration>,
    /// Too many once. From there on the number goes up in small steps.
    careful_from: Option<usize>,
    /// Places, slots and bytes to take away as soon as they are free.
    too_many: [usize; 3],
}

impl Requests {
    /// `most_bytes` may be on their way at a time.
    pub(super) fn new(cfg: &DestinationConfig, most_bytes: usize) -> Self {
        let each = cfg.effective_batch_limits().max_bytes.max(1);
        // (a broker takes many batches on one connection)
        let (fewest, most) = match cfg.concurrency {
            0 if cfg.kind.is_wire() => (FEWEST, FEWEST),
            0 => (FEWEST, (most_bytes / each).clamp(FEWEST, MOST)),
            set => (set.min(MOST_SET), set.min(MOST_SET)),
        };
        let waiting = cfg.queue_byte_cap();
        let room = Room {
            each,
            waiting,
            most: if cfg.max_queue_bytes > 0 {
                waiting
            } else {
                waiting + most_bytes
            },
        };
        Self {
            places: Arc::new(Semaphore::new(fewest)),
            slots: Arc::new(Semaphore::new(2 * fewest)),
            bytes: Arc::new(Semaphore::new(room.at(fewest))),
            at_once: AtomicUsize::new(fewest),
            fewest,
            most,
            room,
            was_full: AtomicBool::new(false),
            seen: Mutex::default(),
        }
    }

    pub(super) fn at_once(&self) -> usize {
        self.at_once.load(Ordering::Relaxed)
    }

    /// Its answers take so long that it gets more requests than the fewest.
    pub(super) fn is_slow(&self) -> bool {
        self.at_once() > self.fewest
    }

    /// The destination was away. It starts with few requests again.
    pub(super) fn start_again(&self) {
        if let Ok(mut seen) = self.seen.lock() {
            self.take_away(&mut seen);
            let now = self.at_once();
            if now == self.fewest {
                return;
            }
            let from_before = self.on_their_way(&seen, now);
            *seen = Seen {
                careful_from: Some(now / 2),
                too_many: seen.too_many,
                from_before,
                ..Seen::default()
            };
            self.change(&mut seen, now, self.fewest);
        }
    }

    fn on_their_way(&self, seen: &Seen, now: usize) -> usize {
        (now + seen.too_many[0]).saturating_sub(self.places.available_permits())
    }

    /// A request goes out. It has its place already.
    pub(super) fn started(&self) {
        if self.places.available_permits() == 0 {
            self.was_full.store(true, Ordering::Relaxed);
        }
    }

    /// An answer came, or none in time.
    pub(super) fn answered(&self, took: Duration, is_refused: bool) {
        if self.fewest == self.most {
            return;
        }
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        self.take_away(&mut seen);
        if seen.from_before > 0 {
            seen.from_before -= 1;
            if seen.from_before == 0 {
                self.was_full.store(false, Ordering::Relaxed);
            }
            return;
        }
        seen.answers += 1;
        seen.took += took;
        seen.refused += usize::from(is_refused);
        let now = self.at_once();
        if seen.answers >= now {
            let was_full = self.was_full.swap(false, Ordering::Relaxed);
            let next = seen.next(now, self.fewest, was_full).min(self.most);
            if next != now {
                // (this one has its place until it is over)
                seen.from_before = self.on_their_way(&seen, now).saturating_sub(1);
                self.change(&mut seen, now, next);
            }
        }
    }

    /// The bytes of a request that is over are free again, if they are not to be taken away.
    pub(super) fn give_back(&self, permits: Vec<OwnedSemaphorePermit>) {
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        for mut permit in permits {
            let less = seen.too_many[2].min(permit.num_permits());
            if let Some(gone) = permit.split(less) {
                gone.forget();
                seen.too_many[2] -= less;
            }
        }
    }

    fn change(&self, seen: &mut Seen, now: usize, next: usize) {
        let sizes = |at_once: usize| [at_once, 2 * at_once, self.room.at(at_once)];
        let all = [&self.places, &self.slots, &self.bytes];
        for (i, (now, next)) in sizes(now).into_iter().zip(sizes(next)).enumerate() {
            let more = next.saturating_sub(now);
            let kept = seen.too_many[i].min(more);
            seen.too_many[i] -= kept;
            all[i].add_permits(more - kept);
            seen.too_many[i] += now.saturating_sub(next);
        }
        self.take_away(seen);
        self.at_once.store(next, Ordering::Relaxed);
    }

    fn take_away(&self, seen: &mut Seen) {
        let all = [&self.places, &self.slots, &self.bytes];
        for (from, too_many) in all.into_iter().zip(&mut seen.too_many) {
            if *too_many > 0 {
                *too_many -= from.forget_permits(*too_many);
            }
        }
    }
}

impl Seen {
    /// How many requests to allow after these answers, and start to count again.
    fn next(&mut self, now: usize, fewest: usize, was_full: bool) -> usize {
        let answers = self.answers.max(1);
        let took = self.took / u32::try_from(answers).unwrap_or(u32::MAX);
        // Few requests do not wait for each other there, so this is how long an answer takes.
        let mut usual = self
            .usual
            .filter(|_| now > fewest)
            .map_or(took, |usual| usual.min(took));
        let is_slower = took > usual * 3 / 2;
        // (one error in many answers says nothing)
        let is_refused = self.refused * 20 > answers;
        let is_first = self.before_less.is_none();
        let mut before_less = None;
        let next = if is_refused {
            before_less = Some(took);
            now / 2
        } else if is_slower
            && self
                .before_less
                .is_some_and(|before| took * 16 > before * 15)
        {
            // Fewer requests did not help. The way there is longer now, or others keep it busy.
            usual = took;
            now
        } else if is_slower {
            before_less = Some(took);
            now - now / 8
        } else if !was_full || took < BUSY_AFTER {
            now
        } else if self.careful_from.is_some_and(|from| 2 * now > from) {
            now + now / 8
        } else {
            now * 2
        }
        .max(fewest);
        *self = Self {
            usual: Some(usual),
            before_less,
            careful_from: if next < now && is_first {
                Some(next)
            } else {
                self.careful_from
            },
            too_many: self.too_many,
            ..Self::default()
        };
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destinations::DestinationKind;

    const MIB: usize = 1024 * 1024;

    fn requests(kind: DestinationKind, concurrency: usize) -> Requests {
        let cfg = DestinationConfig {
            kind,
            concurrency,
            ..Default::default()
        };
        Requests::new(&cfg, 512 * MIB)
    }

    /// `rounds` times, all places are taken and each request gets its `answer`.
    fn run(requests: &Requests, rounds: usize, answer: impl Fn(usize) -> (u64, bool)) -> usize {
        for _ in 0..rounds {
            let mut taken = Vec::new();
            while taken.len() < requests.at_once() {
                taken.push(requests.places.try_acquire().unwrap());
                requests.started();
            }
            let (took_ms, is_refused) = answer(taken.len());
            for _ in &taken {
                requests.answered(Duration::from_millis(took_ms), is_refused);
            }
        }
        requests.at_once()
    }

    #[test]
    fn a_slow_destination_gets_as_many_requests_as_it_can_take() {
        let far_away = requests(DestinationKind::Webhook, 0);
        let room = far_away.bytes.available_permits();
        assert_eq!(run(&far_away, 40, |_| (50, false)), MOST);
        assert_eq!(far_away.places.available_permits(), MOST);
        assert_eq!(far_away.slots.available_permits(), 2 * MOST);
        let each = far_away.room.each;
        assert_eq!(
            far_away.bytes.available_permits(),
            room + (MOST - FEWEST) * each
        );

        // This one works on 32 at a time, and the others wait there.
        let small = requests(DestinationKind::Webhook, 0);
        let answer = |at_once: usize| (20 * at_once.max(32) as u64 / 32, false);
        for _ in 0..400 {
            let at_once = run(&small, 1, answer);
            assert!(at_once <= 2 * 32, "{at_once}");
        }
        let at_once = run(&small, 1, answer);
        assert!(at_once >= 32, "{at_once}");

        // It asks for less, and what may wait goes down with the number.
        assert_eq!(run(&small, 40, |_| (20, true)), FEWEST);
        assert_eq!(small.places.available_permits(), FEWEST);
        assert_eq!(small.slots.available_permits(), 2 * FEWEST);
        assert_eq!(small.bytes.available_permits(), room);
        // It is well again: up to half of what it had, the number goes up fast.
        assert!(run(&small, 3, |_| (20, false)) >= 2 * FEWEST);
    }

    #[test]
    fn after_an_outage_it_starts_with_few_requests_and_is_soon_back() {
        let back = requests(DestinationKind::Webhook, 0);
        run(&back, 40, |_| (50, false));
        let mut taken: Vec<_> = (0..MOST).map(|_| back.places.try_acquire()).collect();
        // Most of them fail before the first try alone, one after it.
        while taken.len() > 1 {
            back.answered(Duration::from_millis(50), true);
            taken.pop();
        }
        back.start_again();
        assert_eq!(back.at_once(), FEWEST);
        back.answered(Duration::from_millis(50), true);
        drop(taken);
        run(&back, 1, |_| (50, false));
        assert_eq!(back.places.available_permits(), back.at_once());
        // Up to a quarter of what it had it doubles.
        assert!(run(&back, 8, |_| (50, false)) >= MOST / 4);
        // With few requests an error does not make it careful.
        let few = requests(DestinationKind::Webhook, 0);
        run(&few, 5, |_| (50, true));
        assert!(run(&few, 12, |_| (50, false)) >= 256);
    }

    #[test]
    fn a_longer_way_is_not_taken_for_too_many_requests() {
        let moved = requests(DestinationKind::Webhook, 0);
        assert_eq!(run(&moved, 40, |_| (50, false)), MOST);
        for _ in 0..40 {
            let at_once = run(&moved, 1, |_| (90, false));
            assert!(at_once >= MOST * 3 / 4, "{at_once}");
        }
        assert_eq!(moved.at_once(), MOST);
        // One answer in fifty is an error.
        for _ in 0..20 {
            for i in 0..moved.at_once() {
                moved.started();
                moved.answered(Duration::from_millis(90), i % 50 == 0);
            }
        }
        assert_eq!(moved.at_once(), MOST);
    }

    #[test]
    fn bytes_in_use_are_taken_away_when_they_come_back() {
        let small = requests(DestinationKind::Webhook, 0);
        let least = small.bytes.available_permits();
        run(&small, 40, |_| (50, false));
        let all = u32::try_from(small.bytes.available_permits()).unwrap();
        let taken = Arc::clone(&small.bytes).try_acquire_many_owned(all);
        run(&small, 40, |_| (50, true));
        assert_eq!(small.at_once(), FEWEST);
        small.give_back(vec![taken.unwrap()]);
        assert_eq!(small.bytes.available_permits(), least);
    }

    #[test]
    fn the_memory_of_the_machine_limits_the_number() {
        let cfg = |max_queue_bytes| DestinationConfig {
            kind: DestinationKind::Webhook,
            max_queue_bytes,
            ..Default::default()
        };
        let small = Requests::new(&cfg(0), 64 * MIB);
        assert_eq!(run(&small, 60, |_| (50, false)), 64 * MIB / small.room.each);
        // A set size stays as it is.
        let set = Requests::new(&cfg(48 * MIB), 48 * MIB);
        run(&set, 60, |_| (50, false));
        assert_eq!(set.bytes.available_permits(), 48 * MIB);
    }

    #[test]
    fn the_number_stays_when_more_requests_do_not_help() {
        let fast = requests(DestinationKind::Webhook, 0);
        assert_eq!(run(&fast, 50, |_| (1, false)), FEWEST);
        // It is slow, but few requests are enough for what there is to send.
        for _ in 0..500 {
            let _place = fast.places.try_acquire().unwrap();
            fast.started();
            fast.answered(Duration::from_millis(50), false);
        }
        assert_eq!(fast.at_once(), FEWEST);

        for (kind, set, at_once) in [
            (DestinationKind::Webhook, 1, 1),
            (DestinationKind::Webhook, 16, 16),
            (DestinationKind::Kafka, 0, FEWEST),
        ] {
            assert_eq!(run(&requests(kind, set), 50, |_| (50, false)), at_once);
        }
    }
}
