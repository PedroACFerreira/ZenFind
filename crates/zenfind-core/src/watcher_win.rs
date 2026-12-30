use super::*;
use std::ffi::c_void;
use std::fs::File;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};

#[repr(C)]
struct Overlapped {
    internal: [usize; 2],
    offset: [u32; 2],
    event: RawHandle,
}

impl Overlapped {
    fn with(event: RawHandle) -> Self {
        Self {
            internal: [0; 2],
            offset: [0; 2],
            event,
        }
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateEventW(sec: *const c_void, manual: i32, set: i32, name: *const u16) -> RawHandle;
    fn SetEvent(event: RawHandle) -> i32;
    fn ResetEvent(event: RawHandle) -> i32;
    fn WaitForMultipleObjects(n: u32, handles: *const RawHandle, all: i32, ms: u32) -> u32;
    fn WaitForSingleObject(handle: RawHandle, ms: u32) -> u32;
    fn ReadDirectoryChangesW(
        dir: *mut c_void,
        buf: *mut c_void,
        len: u32,
        subtree: i32,
        filter: u32,
        returned: *mut u32,
        overlapped: *mut Overlapped,
        done: *const c_void,
    ) -> i32;
    fn GetOverlappedResult(
        file: *mut c_void,
        overlapped: *mut Overlapped,
        n: *mut u32,
        wait: i32,
    ) -> i32;
    fn CancelIoEx(file: *mut c_void, overlapped: *mut Overlapped) -> i32;
    fn GetLongPathNameW(short: *const u16, long: *mut u16, len: u32) -> u32;
}

const ERROR_NOTIFY_ENUM_DIR: i32 = 1022;
const INFINITE: u32 = u32::MAX;
const MOST_ROOTS: usize = 63;
const REOPEN_MS: u32 = 5_000;

fn new_event() -> Option<OwnedHandle> {
    unsafe {
        let event = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        (!event.is_null()).then(|| OwnedHandle::from_raw_handle(event))
    }
}

struct Root {
    path: PathBuf,
    dir: File,
    event: OwnedHandle,
    overlapped: Box<Overlapped>,
    buf: Vec<u32>,
}

impl Root {
    fn open(path: &Path) -> Option<Self> {
        const FILE_LIST_DIRECTORY: u32 = 1;
        const SHARE_READ_WRITE_DELETE: u32 = 7;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
        let dir = std::fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY)
            .share_mode(SHARE_READ_WRITE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED)
            .open(path)
            .ok()?;
        let mut root = Self {
            path: path.to_path_buf(),
            dir,
            event: new_event()?,
            overlapped: Box::new(Overlapped::with(std::ptr::null_mut())),
            buf: vec![0; 64 * 1024],
        };
        if root.read().is_err() {
            root.buf = vec![0; 16 * 1024];
            root.read().ok()?;
        }
        Some(root)
    }

    fn read(&mut self) -> io::Result<()> {
        const NAMES_ATTRIBUTES_SIZE_LAST_WRITE: u32 = 0x1 | 0x2 | 0x4 | 0x8 | 0x10;
        *self.overlapped = Overlapped::with(self.event.as_raw_handle());
        let ok = unsafe {
            ResetEvent(self.event.as_raw_handle());
            ReadDirectoryChangesW(
                self.dir.as_raw_handle(),
                self.buf.as_mut_ptr().cast(),
                (self.buf.len() * 4) as u32,
                1,
                NAMES_ATTRIBUTES_SIZE_LAST_WRITE,
                std::ptr::null_mut(),
                &mut *self.overlapped,
                std::ptr::null(),
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        self.overlapped.internal[0] = 0;
        Err(e)
    }

    fn take(&mut self, raw: &mut Vec<u8>, feed: &ChangeFeed) -> bool {
        let mut n = 0u32;
        let ok = unsafe {
            GetOverlappedResult(self.dir.as_raw_handle(), &mut *self.overlapped, &mut n, 0)
        };
        let too_many = |e: &io::Error| e.raw_os_error() == Some(ERROR_NOTIFY_ENUM_DIR);
        if ok == 0 && !too_many(&io::Error::last_os_error()) {
            return false;
        }
        raw.clear();
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast(), self.buf.len() * 4) };
        raw.extend_from_slice(&bytes[..(n as usize).min(bytes.len())]);
        let mut lost = ok == 0 || n == 0;
        let mut again = self.read();
        if again.as_ref().is_err_and(too_many) {
            lost = true;
            again = self.read();
        }
        if lost {
            feed.report([(self.path.clone(), change::LOST)]);
        } else {
            feed.report(changes(&self.path, raw));
        }
        again.is_ok()
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let (dir, mut n) = (self.dir.as_raw_handle(), 0u32);
        unsafe {
            CancelIoEx(dir, &mut *self.overlapped);
            GetOverlappedResult(dir, &mut *self.overlapped, &mut n, 1);
        }
    }
}

fn changes(root: &Path, raw: &[u8]) -> Vec<(PathBuf, u8)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(rec) = raw.get(at..).filter(|r| r.len() >= 12) {
        let word = |i: usize| u32::from_le_bytes(rec[i..i + 4].try_into().unwrap());
        let (next, action, len) = (word(0) as usize, word(4), word(8) as usize);
        let name: Vec<u16> = rec[12..12usize.saturating_add(len).min(rec.len())]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let what = match action {
            1 | 5 => change::NEW,
            2 | 4 => change::GONE,
            _ => change::EDITED,
        };
        let path = root.join(std::ffi::OsString::from_wide(&name));
        if name.split(|&c| c == u16::from(b'\\')).any(is_short_name) {
            match long_path(&path) {
                Some(long) => out.push((long, what)),
                None => {
                    let dir = path.parent().unwrap_or(root);
                    let dir = long_path(dir).unwrap_or_else(|| dir.to_path_buf());
                    out.push((crate::paths::index_path(&dir).into_owned(), change::LIST));
                    out.push((crate::paths::index_path(&path).into_owned(), what));
                }
            }
        } else {
            out.push((crate::paths::index_path(&path).into_owned(), what));
        }
        if next == 0 {
            break;
        }
        let Some(next_at) = at.checked_add(next) else {
            break;
        };
        at = next_at;
    }
    out
}

fn is_short_name(name: &[u16]) -> bool {
    name.len() <= 12
        && name
            .windows(2)
            .any(|w| w[0] == u16::from(b'~') && (0x30..0x3a).contains(&w[1]))
}

fn long_path(path: &Path) -> Option<PathBuf> {
    let mut short: Vec<u16> = path.as_os_str().encode_wide().collect();
    for unit in &mut short {
        if *unit == u16::from(b'/') {
            *unit = u16::from(b'\\');
        }
    }
    if short.len() >= 248 && !short.starts_with(&[0x5c, 0x5c, 0x3f, 0x5c]) {
        if short.starts_with(&[0x5c, 0x5c]) {
            let mut v = vec![0x5c, 0x5c, 0x3f, 0x5c, 0x55, 0x4e, 0x43, 0x5c];
            v.extend_from_slice(&short[2..]);
            short = v;
        } else {
            let mut v = vec![0x5c, 0x5c, 0x3f, 0x5c];
            v.extend_from_slice(&short);
            short = v;
        }
    }
    short.push(0);
    let mut long = vec![0u16; 32_768];
    let n = unsafe { GetLongPathNameW(short.as_ptr(), long.as_mut_ptr(), long.len() as u32) };
    let long = long.get(..n as usize).filter(|l| !l.is_empty())?;
    let long = PathBuf::from(std::ffi::OsString::from_wide(long));
    Some(crate::paths::index_path(&long).into_owned())
}

struct Shared {
    wake: OwnedHandle,
    stop: AtomicBool,
    /// `(asked_ticket, answered_ticket, all_roots_open)`
    flushes: Mutex<(u64, u64, bool)>,
    answered: Condvar,
}

pub(super) struct Watch {
    shared: Arc<Shared>,
    reader: Option<thread::JoinHandle<()>>,
}

impl Watch {
    pub(super) fn open(roots: &[PathBuf], feed: Arc<ChangeFeed>) -> Option<Self> {
        if roots.len() > MOST_ROOTS {
            return None;
        }
        let shared = Arc::new(Shared {
            wake: new_event()?,
            stop: AtomicBool::new(false),
            flushes: Mutex::new((0, 0, true)),
            answered: Condvar::new(),
        });
        let (tell, opened) = std::sync::mpsc::channel();
        let (theirs, roots) = (Arc::clone(&shared), roots.to_vec());
        let reader = thread::Builder::new()
            .name("zenfind-changes".into())
            .spawn(move || {
                let open: Option<Vec<_>> = roots
                    .iter()
                    .map(|p| Root::open(&crate::paths::index_path(p)).map(Some))
                    .collect();
                let _ = tell.send(open.is_some());
                if let Some(open) = open {
                    read_changes(&roots, open, &theirs, &feed);
                }
            })
            .ok()?;
        opened.recv().ok()?.then_some(Self {
            shared,
            reader: Some(reader),
        })
    }
}

impl ChangeSource for Watch {
    fn flush(&self) -> bool {
        let mut flushes = self.shared.flushes.lock().unwrap();
        if !flushes.2 {
            return false;
        }
        flushes.0 += 1;
        let ticket = flushes.0;
        unsafe { SetEvent(self.shared.wake.as_raw_handle()) };
        let (flushes, _) = self
            .shared
            .answered
            .wait_timeout_while(flushes, SYNC_TIMEOUT, |f| f.1 < ticket && f.2)
            .unwrap();
        flushes.1 >= ticket && flushes.2
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        unsafe { SetEvent(self.shared.wake.as_raw_handle()) };
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn read_changes(
    paths: &[PathBuf],
    mut roots: Vec<Option<Root>>,
    shared: &Shared,
    feed: &ChangeFeed,
) {
    let mut raw = Vec::new();
    let mut reopened = Instant::now();
    loop {
        let handles: Vec<RawHandle> = std::iter::once(shared.wake.as_raw_handle())
            .chain(roots.iter().flatten().map(|r| r.event.as_raw_handle()))
            .collect();
        let all_open = handles.len() == roots.len() + 1;
        let timeout = if all_open { INFINITE } else { REOPEN_MS };
        let n = handles.len().min(64) as u32;
        let rc = unsafe { WaitForMultipleObjects(n, handles.as_ptr(), 0, timeout) };
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        if rc == 0xFFFF_FFFF {
            let err = std::io::Error::last_os_error();
            eprintln!(
                "[zenfindd] warning: WaitForMultipleObjects failed ({err}) — resetting watches and backing off"
            );
            for root in &mut roots {
                if let Some(r) = root.take() {
                    feed.report([(r.path.clone(), change::LOST)]);
                }
            }
            {
                let mut flushes = shared.flushes.lock().unwrap();
                flushes.2 = false;
                flushes.1 = flushes.0;
                shared.answered.notify_all();
            }
            reopened = Instant::now();
            thread::sleep(Duration::from_millis(250));
            continue;
        }
        unsafe { ResetEvent(shared.wake.as_raw_handle()) };
        let asked = shared.flushes.lock().unwrap().0;
        for _ in 0..2 {
            for root in &mut roots {
                let is_done =
                    |r: &Root| unsafe { WaitForSingleObject(r.event.as_raw_handle(), 0) } == 0;
                if let Some(r) = root.as_mut().filter(|r| is_done(r))
                    && !r.take(&mut raw, feed)
                {
                    feed.report([(r.path.clone(), change::LOST)]);
                    *root = None;
                }
            }
        }
        {
            let mut flushes = shared.flushes.lock().unwrap();
            let now_all_open = roots.iter().all(Option::is_some);
            flushes.2 = now_all_open;
            if asked > flushes.1 || !now_all_open {
                flushes.1 = asked;
                shared.answered.notify_all();
            }
        }
        if !all_open && reopened.elapsed().as_millis() >= u128::from(REOPEN_MS) {
            reopened = Instant::now();
            for (root, path) in roots.iter_mut().zip(paths) {
                if root.is_none() {
                    *root = Root::open(&crate::paths::index_path(path));
                    if root.is_some() {
                        feed.report([(crate::paths::index_path(path).into_owned(), change::LOST)]);
                    }
                }
            }
            if roots.iter().all(Option::is_some) {
                shared.flushes.lock().unwrap().2 = true;
            }
        }
    }
}
