use std::{
    cell::Cell,
    future::Future,
    io::{self, Write},
    time::Duration,
};
use tokio::time::{self, MissedTickBehavior};

pub(crate) struct Progress {
    enabled: bool,
    total: Option<usize>,
    completed: Cell<usize>,
    skipped: Cell<usize>,
    background: Cell<usize>,
    queued: Cell<usize>,
    visible: Cell<bool>,
}

impl Progress {
    pub(crate) fn new(enabled: bool, total: Option<usize>) -> Self {
        Self {
            enabled,
            total,
            completed: Cell::new(0),
            skipped: Cell::new(0),
            background: Cell::new(0),
            queued: Cell::new(0),
            visible: Cell::new(false),
        }
    }

    pub(crate) fn advance(&self, skipped: bool) {
        if self.enabled {
            self.completed.set(self.completed.get() + 1);
            self.skipped.set(self.skipped.get() + usize::from(skipped));
        }
    }

    pub(crate) fn set_background(&self, count: usize, queued: usize) {
        self.background.set(count);
        self.queued.set(queued);
    }

    pub(crate) fn clear(&self) {
        if self.visible.replace(false) {
            let mut output = io::stderr().lock();
            let _ = write!(output, "\r\x1b[K").and_then(|()| output.flush());
        }
    }

    fn draw(&self, frame: char) {
        let mut output = io::stderr().lock();
        let _ = match self.total {
            Some(total) => write!(
                output,
                "\r\x1b[K{frame} Sites: {}/{} ({} skipped, {} background, {} queued)",
                self.completed.get(),
                total,
                self.skipped.get(),
                self.background.get(),
                self.queued.get()
            ),
            None => write!(output, "\r\x1b[K{frame} Loading rules"),
        }
        .and_then(|()| output.flush());
        self.visible.set(true);
    }

    pub(crate) async fn watch<T>(&self, future: impl Future<Output = T>) -> T {
        if !self.enabled {
            return future.await;
        }
        let mut frames = ['|', '/', '-', '\\'].into_iter().cycle();
        let mut timer = time::interval(Duration::from_millis(120));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        timer.tick().await;
        self.draw(frames.next().unwrap_or('|'));
        tokio::pin!(future);
        loop {
            tokio::select! {
                result = &mut future => {
                    self.clear();
                    return result;
                }
                _ = timer.tick() => self.draw(frames.next().unwrap_or('|')),
            }
        }
    }

    pub(crate) fn finish(&self) {
        if self.enabled && self.total == Some(self.completed.get()) {
            let mut output = io::stderr().lock();
            let checked = self.completed.get() - self.skipped.get();
            let _ = writeln!(
                output,
                "Sites: {}/{} ({} checked, {} skipped)",
                self.completed.get(),
                self.completed.get(),
                checked,
                self.skipped.get()
            );
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.clear();
    }
}
