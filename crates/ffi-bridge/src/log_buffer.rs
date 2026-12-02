use parking_lot::Mutex;
use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::sync::{LazyLock, Once};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

const MAX_LOG_LINES: usize = 300;

static LOG_BUFFER: LazyLock<Mutex<VecDeque<String>>> =
    LazyLock::new(|| Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)));
static INIT_ONCE: Once = Once::new();

pub fn init_logging() {
    INIT_ONCE.call_once(|| {
        let _ = tracing::subscriber::set_global_default(RingBufferSubscriber);
    });
}

pub fn push_line(line: String) {
    let mut guard = LOG_BUFFER.lock();
    if guard.len() >= MAX_LOG_LINES {
        guard.pop_front();
    }
    guard.push_back(line);
}

pub fn recent_logs() -> Vec<String> {
    LOG_BUFFER.lock().iter().cloned().collect()
}

pub fn clear_logs() {
    LOG_BUFFER.lock().clear();
}

struct RingBufferSubscriber;

impl Subscriber for RingBufferSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let level = *metadata.level();
        if level <= Level::INFO {
            return true;
        }
        let target = metadata.target();
        level <= Level::DEBUG
            && (target.starts_with("kaisen_")
                || target.starts_with("ts_runtime::multiderp")
                || target.starts_with("ts_runtime::disco")
                || target.starts_with("ts_runtime::direct")
                || target.starts_with("ts_runtime::control_runner")
                || target.starts_with("ts_derp")
                || target.starts_with("ts_tunnel"))
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let meta = event.metadata();
        if !self.enabled(meta) {
            return;
        }

        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let hh = (secs / 3600) % 24;
        let mm = (secs / 60) % 60;
        let ss = secs % 60;

        let level = match *meta.level() {
            Level::ERROR => "ERR",
            Level::WARN => "WRN",
            Level::INFO => "INF",
            Level::DEBUG => "DBG",
            Level::TRACE => "TRC",
        };

        let mut visitor = LineVisitor::default();
        event.record(&mut visitor);

        let target = meta
            .target()
            .strip_prefix("kaisen_")
            .unwrap_or(meta.target());
        let mut line = String::with_capacity(128);
        let _ = write!(line, "{hh:02}:{mm:02}:{ss:02} [{level}] {target}: ");
        if !visitor.message.is_empty() {
            line.push_str(&visitor.message);
        }
        if !visitor.fields.is_empty() {
            if !visitor.message.is_empty() {
                line.push(' ');
            }
            line.push_str(&visitor.fields);
        }
        push_line(line);
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct LineVisitor {
    message: String,
    fields: String,
}

impl Visit for LineVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            if !self.fields.is_empty() {
                self.fields.push(' ');
            }
            let _ = write!(self.fields, "{}={value}", field.name());
        }
    }
}
