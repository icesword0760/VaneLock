//! Durable, opaque monitoring state. Only the writer thread touches SQLite after open.
use anyhow::{anyhow, ensure, Result};
use rusqlite::{params, Connection, OpenFlags};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::ErrorKind,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

/// A missing meta value leaves the session unchanged. A missing row value deletes that ID.
#[derive(Default)]
pub struct Batch {
    pub meta: Option<Vec<u8>>,
    pub rows: BTreeMap<String, Option<Vec<u8>>>,
}

impl Batch {
    fn merge(&mut self, newer: Self) {
        if newer.meta.is_some() {
            self.meta = newer.meta;
        }
        self.rows.extend(newer.rows);
    }

    fn write(&self, db: &mut Connection) -> Result<()> {
        if self.meta.is_none() && self.rows.is_empty() {
            return Ok(());
        }
        let tx = db.transaction()?;
        if let Some(meta) = &self.meta {
            ensure!(tx.execute("UPDATE session SET data=? WHERE id=1", [meta])? == 1);
        }
        {
            let mut save = tx.prepare(
                "INSERT INTO events(id,data) VALUES(?,?)
                 ON CONFLICT(id) DO UPDATE SET data=excluded.data",
            )?;
            let mut delete = tx.prepare("DELETE FROM events WHERE id=?")?;
            for (id, data) in &self.rows {
                match data {
                    Some(bytes) => save.execute(params![id, bytes])?,
                    None => delete.execute([id])?,
                };
            }
        }
        tx.commit()?;
        Ok(())
    }
}

#[derive(Default)]
struct Pending {
    state: Mutex<PendingState>,
    failed: AtomicBool,
    completed: Mutex<Option<std::result::Result<(), String>>>,
}

#[derive(Default)]
struct PendingState {
    batch: Batch,
    stopping: bool,
}

enum Signal {
    Write,
    Flush(mpsc::Sender<bool>),
}

#[derive(Clone)]
pub struct Store {
    pending: Arc<Pending>,
    signal: SyncSender<Signal>,
    worker: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
}

impl Store {
    pub fn open(path: &Path) -> Result<(Self, Batch)> {
        let (db, initial) = load(path)?;
        let pending = Arc::new(Pending::default());
        let (signal, rx) = mpsc::sync_channel(1);
        let inbox = Arc::clone(&pending);
        let worker = thread::Builder::new()
            .name("monitor-store".into())
            .spawn(move || write_loop(db, rx, inbox))?;
        Ok((
            Self {
                pending,
                signal,
                worker: Arc::new(Mutex::new(Some(worker))),
            },
            initial,
        ))
    }

    /// The only lock here protects the in-memory changes, never a database operation.
    pub fn submit(&self, batch: Batch) {
        let mut state = self.pending.state.lock().unwrap();
        if state.stopping {
            return;
        }
        state.batch.merge(batch);
        // A full channel means a wakeup is already queued to drain these changes.
        let _ = self.signal.try_send(Signal::Write);
    }

    pub fn failed(&self) -> bool {
        self.pending.failed.load(Ordering::Acquire)
            || (self
                .worker
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|worker| worker.is_finished())
                && self.pending.completed.lock().unwrap().is_none())
    }

    /// Wait for all preceding submissions to commit. Call outside the guard lock.
    pub fn flush(&self) -> Result<()> {
        self.flush_timeout(Duration::from_secs(5))
    }

    fn flush_timeout(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        if self.pending.state.lock().unwrap().stopping {
            return self.wait_for_shutdown(deadline);
        }
        let (reply, answer) = mpsc::channel();
        let mut signal = Signal::Flush(reply);
        loop {
            match self.signal.try_send(signal) {
                Ok(()) => break,
                Err(TrySendError::Full(value)) => signal = value,
                Err(TrySendError::Disconnected(_)) => {
                    return Err(anyhow!("监测记录写入线程已退出"));
                }
            }
            ensure!(Instant::now() < deadline, "本地监测记录保存超时");
            thread::sleep(Duration::from_millis(1));
        }
        ensure!(
            answer
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap_or(false),
            "本地监测记录保存失败或超时"
        );
        Ok(())
    }

    pub fn shutdown(&self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        self.pending.state.lock().unwrap().stopping = true;
        let _ = self.signal.try_send(Signal::Write);
        self.wait_for_shutdown(deadline)
    }

    fn wait_for_shutdown(&self, deadline: Instant) -> Result<()> {
        loop {
            let mut worker = self.worker.lock().unwrap();
            if worker.as_ref().is_none_or(|worker| worker.is_finished()) {
                if let Some(worker) = worker.take() {
                    if worker.join().is_err() {
                        self.pending.failed.store(true, Ordering::Release);
                        *self.pending.completed.lock().unwrap() =
                            Some(Err("监测记录写入线程异常退出".into()));
                    }
                }
                return self
                    .pending
                    .completed
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| Err("监测记录写入线程未完成保存".into()))
                    .map_err(|message| anyhow!(message));
            }
            drop(worker);
            ensure!(Instant::now() < deadline, "本地监测记录关闭超时");
            thread::sleep(Duration::from_millis(1));
        }
    }
}

fn write_loop(mut db: Connection, rx: Receiver<Signal>, pending: Arc<Pending>) {
    let mut dirty = Batch::default();
    let mut retry = false;
    loop {
        let signal = if retry {
            match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(signal) => Some(signal),
                Err(RecvTimeoutError::Timeout) => Some(Signal::Write),
                Err(RecvTimeoutError::Disconnected) => None,
            }
        } else {
            rx.recv().ok()
        };
        let (changes, stopping) = {
            let mut state = pending.state.lock().unwrap();
            (std::mem::take(&mut state.batch), state.stopping)
        };
        // Failed writes are older than every pending operation, including deletions.
        dirty.merge(changes);
        retry = dirty.write(&mut db).is_err();
        pending.failed.store(retry, Ordering::Release);
        if !retry {
            dirty = Batch::default();
        }
        let disconnected = signal.is_none();
        match signal {
            Some(Signal::Flush(reply)) => {
                let _ = reply.send(!retry);
            }
            Some(Signal::Write) => {}
            None => {}
        }
        if stopping || disconnected {
            drop(db);
            *pending.completed.lock().unwrap() = Some(if retry {
                Err("本地监测记录保存失败".into())
            } else {
                Ok(())
            });
            break;
        }
    }
}

fn load(path: &Path) -> Result<(Connection, Batch)> {
    ensure!(path.is_absolute(), "监测数据库缺少应用数据目录");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow!("无效的监测数据库路径"))?;
    fs::create_dir_all(parent)?;
    // Resolve system aliases of the parent (including the macOS temp directory).
    let path = parent.canonicalize()?.join(
        path.file_name()
            .ok_or_else(|| anyhow!("无效的数据库文件名"))?,
    );
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        #[cfg(target_os = "macos")]
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let (file, new) = match options.open(&path) {
        Ok(file) => (file, true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            ensure!(
                fs::symlink_metadata(&path)?.is_file(),
                "无效的监测数据库文件"
            );
            (options.create_new(false).open(&path)?, false)
        }
        Err(e) => return Err(e.into()),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        ensure!(file.metadata()?.nlink() == 1, "无效的监测数据库链接");
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    drop(file);
    let mut db = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_millis(500))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
        PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;",
    )?;
    let tx = db.transaction()?;
    if new {
        tx.execute_batch(
            "CREATE TABLE session(id INTEGER PRIMARY KEY CHECK(id=1), data BLOB) STRICT;
            INSERT INTO session VALUES(1,NULL);
            CREATE TABLE events(id TEXT PRIMARY KEY, data BLOB NOT NULL) STRICT;
            PRAGMA user_version=1;",
        )?;
    } else {
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(version == 1, "不支持的监测数据库版本");
        let check: String = tx.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        ensure!(check == "ok", "监测数据库损坏");
    }
    let meta = tx.query_row("SELECT data FROM session WHERE id=1", [], |r| r.get(0))?;
    let rows = tx
        .prepare("SELECT id,data FROM events")?
        .query_map([], |r| Ok((r.get(0)?, Some(r.get(1)?))))?
        .collect::<rusqlite::Result<_>>()?;
    tx.commit()?;
    Ok((db, Batch { meta, rows }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Db(PathBuf);

    impl Db {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
            fs::create_dir(&dir).unwrap();
            Self(dir.join("monitor.db"))
        }
    }

    impl Drop for Db {
        fn drop(&mut self) {
            if let Some(directory) = self.0.parent() {
                let _ = fs::remove_dir_all(directory);
            }
        }
    }

    fn changes(meta: Option<u8>, rows: &[(&str, Option<u8>)]) -> Batch {
        Batch {
            meta: meta.map(|v| vec![v]),
            rows: rows
                .iter()
                .map(|(id, v)| (id.to_string(), v.map(|n| vec![n])))
                .collect(),
        }
    }

    #[test]
    fn shutdown_drains_closes_and_rejects_later_submissions() {
        let db = Db::new();
        let (writer, _) = Store::open(&db.0).unwrap();
        writer.submit(changes(Some(7), &[("saved", Some(7))]));
        writer.shutdown(Duration::from_secs(2)).unwrap();
        writer.submit(changes(Some(8), &[("late", Some(8))]));
        writer.shutdown(Duration::from_secs(2)).unwrap();
        assert!(writer.worker.lock().unwrap().is_none());
        let (reader, state) = Store::open(&db.0).unwrap();
        assert_eq!(state.meta, Some(vec![7]));
        assert_eq!(state.rows, changes(None, &[("saved", Some(7))]).rows);
        reader.shutdown(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn shutdown_timeout_is_bounded_and_can_be_retried() {
        let db = Db::new();
        let (writer, _) = Store::open(&db.0).unwrap();
        let control = Connection::open(&db.0).unwrap();
        control.execute_batch("BEGIN EXCLUSIVE").unwrap();
        writer.submit(changes(Some(1), &[]));
        let start = std::time::Instant::now();
        assert!(writer.shutdown(Duration::from_millis(20)).is_err());
        assert!(start.elapsed() < Duration::from_millis(250));
        control.execute_batch("ROLLBACK").unwrap();
        writer.shutdown(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn concurrent_shutdown_callers_join_once_and_keep_saved_data() {
        let db = Db::new();
        let (writer, _) = Store::open(&db.0).unwrap();
        writer.submit(changes(Some(3), &[]));
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let writer = writer.clone();
                thread::spawn(move || writer.shutdown(Duration::from_secs(2)))
            })
            .collect();
        for task in tasks {
            task.join().unwrap().unwrap();
        }
        assert!(writer.worker.lock().unwrap().is_none());
    }

    #[test]
    fn flush_has_one_deadline_even_when_sqlite_is_busy() {
        let db = Db::new();
        let (writer, _) = Store::open(&db.0).unwrap();
        let control = Connection::open(&db.0).unwrap();
        control.execute_batch("BEGIN EXCLUSIVE").unwrap();
        writer.submit(changes(Some(4), &[]));
        let start = Instant::now();
        assert!(writer.flush_timeout(Duration::from_millis(20)).is_err());
        assert!(start.elapsed() < Duration::from_millis(250));
        control.execute_batch("ROLLBACK").unwrap();
        writer.shutdown(Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn flush_deadline_includes_waiting_for_a_full_signal_queue() {
        let (signal, receiver) = mpsc::sync_channel(1);
        assert!(signal.try_send(Signal::Write).is_ok());
        let (release, gate) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = gate.recv();
            drop(receiver);
        });
        let writer = Store {
            pending: Arc::new(Pending::default()),
            signal,
            worker: Arc::new(Mutex::new(Some(worker))),
        };
        let start = Instant::now();
        assert!(writer.flush_timeout(Duration::from_millis(20)).is_err());
        assert!(start.elapsed() < Duration::from_millis(250));
        release.send(()).unwrap();
        writer
            .worker
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn shutdown_reports_save_failure_and_still_closes_and_joins() {
        let db = Db::new();
        let (writer, _) = Store::open(&db.0).unwrap();
        let control = Connection::open(&db.0).unwrap();
        control
            .execute_batch(
                "CREATE TRIGGER reject BEFORE INSERT ON events
             BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .unwrap();
        writer.submit(changes(Some(6), &[("rejected", Some(6))]));
        assert!(writer.shutdown(Duration::from_secs(2)).is_err());
        assert!(writer.failed());
        assert!(writer.worker.lock().unwrap().is_none());
        assert!(writer.shutdown(Duration::from_secs(2)).is_err());
        assert!(writer.flush().is_err());
    }

    #[test]
    fn restart_keeps_unmodified_rows_and_applies_latest_edits_and_deletions() {
        let db = Db::new();
        let (writer, initial) = Store::open(&db.0).unwrap();
        assert!(initial.meta.is_none() && initial.rows.is_empty());
        writer.submit(changes(
            Some(1),
            &[("a", Some(1)), ("b", Some(2)), ("c", Some(3))],
        ));
        writer.flush().unwrap();
        writer
            .clone()
            .submit(changes(Some(4), &[("a", Some(4)), ("b", Some(5))]));
        writer.submit(changes(None, &[("b", None)]));
        writer.flush().unwrap();
        drop(writer);
        let (_, state) = Store::open(&db.0).unwrap();
        assert_eq!(state.meta, Some(vec![4]));
        assert_eq!(
            state.rows,
            changes(None, &[("a", Some(4)), ("c", Some(3))]).rows
        );
    }

    #[test]
    fn failed_transaction_rolls_back_and_retries_without_resurrecting_deletions() {
        let db = Db::new();
        let (writer, _) = Store::open(&db.0).unwrap();
        writer.submit(changes(Some(1), &[("old", Some(1))]));
        writer.flush().unwrap();
        let control = Connection::open(&db.0).unwrap();
        control
            .execute_batch(
                "CREATE TRIGGER reject BEFORE INSERT ON events
            BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
            .unwrap();
        writer.submit(changes(Some(2), &[("old", None), ("new", Some(2))]));
        assert!(writer.flush().is_err());
        assert!(writer.failed());
        let (_, state) = Store::open(&db.0).unwrap();
        assert_eq!(state.meta, Some(vec![1]));
        assert_eq!(state.rows, changes(None, &[("old", Some(1))]).rows);
        writer.submit(changes(None, &[("new", None), ("other", Some(3))]));
        control.execute_batch("DROP TRIGGER reject").unwrap();
        writer.flush().unwrap();
        assert!(!writer.failed());
        let (_, state) = Store::open(&db.0).unwrap();
        assert_eq!(state.meta, Some(vec![2]));
        assert_eq!(state.rows, changes(None, &[("other", Some(3))]).rows);
    }

    #[test]
    fn locked_database_accepts_more_samples_and_retries_without_a_flush() {
        use std::time::Instant;
        let db = Db::new();
        let (writer, _) = Store::open(&db.0).unwrap();
        let control = Connection::open(&db.0).unwrap();
        control.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let producer = writer.clone();
        let (done, submitted) = mpsc::channel();
        let task = thread::spawn(move || {
            for n in 0..=255 {
                producer.submit(changes(Some(n), &[("a", Some(n))]));
            }
            done.send(()).unwrap();
        });
        submitted.recv_timeout(Duration::from_secs(2)).unwrap();
        task.join().unwrap();
        assert!(writer.flush().is_err());
        assert!(writer.failed());
        control.execute_batch("ROLLBACK").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while writer.failed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!writer.failed());
        let (_, state) = Store::open(&db.0).unwrap();
        assert_eq!(state.meta, Some(vec![255]));
        assert_eq!(state.rows, changes(None, &[("a", Some(255))]).rows);
    }

    #[test]
    fn refuses_corrupt_truncated_and_unknown_databases_without_overwriting() {
        let db = Db::new();
        for bytes in [b"corrupt".as_slice(), b""] {
            fs::write(&db.0, bytes).unwrap();
            assert!(Store::open(&db.0).is_err());
            assert_eq!(fs::read(&db.0).unwrap(), bytes);
        }
        Connection::open(&db.0)
            .unwrap()
            .execute_batch("PRAGMA user_version=99")
            .unwrap();
        let before = fs::read(&db.0).unwrap();
        assert!(Store::open(&db.0).is_err());
        assert_eq!(fs::read(&db.0).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_links_and_keeps_sqlite_journal_private() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let db = Db::new();
        let (_writer, _) = Store::open(&db.0).unwrap();
        let alias = db.0.with_file_name("alias.db");
        symlink(&db.0, &alias).unwrap();
        assert!(Store::open(&alias).is_err());
        let peer = Connection::open(&db.0).unwrap();
        peer.execute_batch("BEGIN; UPDATE session SET data=x'00'")
            .unwrap();
        let journal = db.0.with_file_name("monitor.db-journal");
        assert_eq!(
            fs::metadata(journal).unwrap().permissions().mode() & 0o777,
            0o600
        );
        peer.execute_batch("ROLLBACK").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn database_is_private_on_creation_and_reopen() {
        use std::os::unix::fs::PermissionsExt;
        let db = Db::new();
        for _ in 0..2 {
            let (writer, _) = Store::open(&db.0).unwrap();
            assert_eq!(
                fs::metadata(&db.0).unwrap().permissions().mode() & 0o777,
                0o600
            );
            drop(writer);
            fs::set_permissions(&db.0, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }
}
