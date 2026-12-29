use super::*;
use std::ffi::{CStr, c_char, c_void};

type Ref = *mut c_void;
type Callback = extern "C" fn(Ref, *mut c_void, usize, *mut c_void, *const u32, *const u64);

#[repr(C)]
struct Context {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    describe: *const c_void,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: [usize; 5];
    fn CFStringCreateWithFileSystemRepresentation(alloc: Ref, path: *const c_char) -> Ref;
    fn CFArrayCreate(alloc: Ref, items: *const Ref, n: isize, callbacks: *const c_void) -> Ref;
    fn CFRelease(obj: Ref);
}

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    fn FSEventStreamCreate(
        alloc: Ref,
        callback: Callback,
        context: *const Context,
        paths: Ref,
        since: u64,
        latency: f64,
        flags: u32,
    ) -> Ref;
    fn FSEventStreamSetDispatchQueue(stream: Ref, queue: Ref);
    fn FSEventStreamStart(stream: Ref) -> u8;
    fn FSEventStreamFlushSync(stream: Ref);
    fn FSEventStreamStop(stream: Ref);
    fn FSEventStreamInvalidate(stream: Ref);
    fn FSEventStreamRelease(stream: Ref);
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> Ref;
    fn dispatch_sync_f(queue: Ref, context: *mut c_void, work: extern "C" fn(*mut c_void));
    fn dispatch_release(queue: Ref);
}

const SINCE_NOW: u64 = u64::MAX;
const LATENCY: f64 = 0.1;
const NO_DEFER: u32 = 0x2;
const WATCH_ROOT: u32 = 0x4;
const FILE_EVENTS: u32 = 0x10;

const MUST_SCAN_SUBDIRS: u32 = 0x1;
const USER_DROPPED: u32 = 0x2;
const KERNEL_DROPPED: u32 = 0x4;
const ROOT_CHANGED: u32 = 0x20;
const MOUNT_OR_UNMOUNT: u32 = 0x40 | 0x80;
const CREATED: u32 = 0x100;
const REMOVED: u32 = 0x200;
const RENAMED: u32 = 0x800;
const LOST_OR_ROOT_FLAGS: u32 = MUST_SCAN_SUBDIRS | USER_DROPPED | KERNEL_DROPPED | ROOT_CHANGED;

struct Target {
    feed: Arc<ChangeFeed>,
    roots: Vec<(PathBuf, PathBuf)>,
    healthy: AtomicBool,
}

impl Target {
    fn index_path(&self, reported: &Path) -> Option<PathBuf> {
        let plain = reported
            .strip_prefix("/System/Volumes/Data")
            .map_or_else(|_| reported.to_path_buf(), |rest| Path::new("/").join(rest));
        [reported, &plain].into_iter().find_map(|path| {
            let (canon, root) = self
                .roots
                .iter()
                .filter(|(canon, _)| path.starts_with(canon))
                .max_by_key(|(canon, _)| canon.as_os_str().len())?;
            let rel = path.strip_prefix(canon).ok()?;
            Some(if rel.as_os_str().is_empty() {
                root.clone()
            } else {
                root.join(rel)
            })
        })
    }

    /// Watched roots whose `canon` or `root` lies at or beneath `reported` (e.g. `/` or `/Users`
    /// when watching `/Users/alice/proj`).
    fn roots_covered_by_ancestor(&self, reported: &Path) -> Vec<PathBuf> {
        let plain = reported
            .strip_prefix("/System/Volumes/Data")
            .map_or_else(|_| reported.to_path_buf(), |rest| Path::new("/").join(rest));
        let mut out = Vec::new();
        for (canon, root) in &self.roots {
            if [reported, &plain]
                .into_iter()
                .any(|ev| canon.starts_with(ev) || root.starts_with(ev))
                && !out.contains(root)
            {
                out.push(root.clone());
            }
        }
        out
    }
}

pub(super) struct Watch {
    stream: Ref,
    queue: Ref,
    target: *mut Target,
}

unsafe impl Send for Watch {}

impl Watch {
    pub(super) fn open(roots: &[PathBuf], feed: Arc<ChangeFeed>) -> Option<Self> {
        let roots: Vec<(PathBuf, PathBuf)> = roots
            .iter()
            .map(|r| Some((std::fs::canonicalize(r).ok()?, r.clone())))
            .collect::<Option<_>>()?;
        let null = std::ptr::null_mut();
        let mut names = Vec::new();
        for (canon, _) in &roots {
            let path = CString::new(canon.as_os_str().as_bytes()).ok()?;
            names.push(path);
        }
        let target = Box::into_raw(Box::new(Target {
            feed,
            roots,
            healthy: AtomicBool::new(true),
        }));
        let context = Context {
            version: 0,
            info: target.cast(),
            retain: std::ptr::null(),
            release: std::ptr::null(),
            describe: std::ptr::null(),
        };
        unsafe {
            let names: Vec<Ref> = names
                .iter()
                .map(|p| CFStringCreateWithFileSystemRepresentation(null, p.as_ptr()))
                .filter(|s| !s.is_null())
                .collect();
            let paths = CFArrayCreate(
                null,
                names.as_ptr(),
                names.len() as isize,
                (&raw const kCFTypeArrayCallBacks).cast(),
            );
            let complete = names.len() == (*target).roots.len() && !paths.is_null();
            let stream = if complete {
                let flags = FILE_EVENTS | NO_DEFER | WATCH_ROOT;
                FSEventStreamCreate(null, report, &context, paths, SINCE_NOW, LATENCY, flags)
            } else {
                null
            };
            names
                .into_iter()
                .chain([paths])
                .filter(|r| !r.is_null())
                .for_each(|r| CFRelease(r));
            if stream.is_null() {
                drop(Box::from_raw(target));
                return None;
            }
            let queue = dispatch_queue_create(c"io.zenfind.changes".as_ptr(), std::ptr::null());
            FSEventStreamSetDispatchQueue(stream, queue);
            let watch = Self {
                stream,
                queue,
                target,
            };
            (FSEventStreamStart(stream) != 0).then_some(watch)
        }
    }
}

impl ChangeSource for Watch {
    fn flush(&self) -> bool {
        extern "C" fn drain_barrier(_: *mut c_void) {}
        if self.stream.is_null() || self.queue.is_null() || self.target.is_null() {
            return false;
        }
        unsafe {
            FSEventStreamFlushSync(self.stream);
            dispatch_sync_f(self.queue, std::ptr::null_mut(), drain_barrier);
            let target = &*self.target;
            target.healthy.load(Ordering::Acquire) && target.feed.queue.lock().unwrap().is_some()
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        extern "C" fn nothing(_: *mut c_void) {}
        unsafe {
            FSEventStreamStop(self.stream);
            FSEventStreamInvalidate(self.stream);
            FSEventStreamRelease(self.stream);
            dispatch_sync_f(self.queue, std::ptr::null_mut(), nothing);
            dispatch_release(self.queue);
            drop(Box::from_raw(self.target));
        }
    }
}

extern "C" fn report(
    _: Ref,
    target: *mut c_void,
    n: usize,
    paths: *mut c_void,
    flags: *const u32,
    _: *const u64,
) {
    let target = unsafe { &*target.cast::<Target>() };
    let paths = unsafe { std::slice::from_raw_parts(paths.cast::<*const c_char>(), n) };
    let flags = unsafe { std::slice::from_raw_parts(flags, n) };
    let mut events = Vec::with_capacity(n);
    for (&raw_ptr, &ev_flags) in paths.iter().zip(flags) {
        let raw = unsafe { CStr::from_ptr(raw_ptr) }.to_bytes();
        let raw = match raw {
            [head @ .., b'/'] if !head.is_empty() => head,
            _ => raw,
        };
        let reported = Path::new(std::ffi::OsStr::from_bytes(raw));
        // Check lost/rescan/root/mount flags BEFORE `index_path` drops ancestor paths such as `/`
        // or `/Users` above a watched `/Users/alice/proj` root!
        if ev_flags & (USER_DROPPED | KERNEL_DROPPED | ROOT_CHANGED) != 0 {
            target.healthy.store(false, Ordering::Release);
        }
        if ev_flags & (LOST_OR_ROOT_FLAGS | MOUNT_OR_UNMOUNT) != 0 {
            let ancestor_roots = target.roots_covered_by_ancestor(reported);
            let mapped = (ev_flags & LOST_OR_ROOT_FLAGS != 0)
                .then(|| target.index_path(reported))
                .flatten();
            if !ancestor_roots.is_empty() || mapped.is_some() {
                for root in &ancestor_roots {
                    events.push((root.clone(), change::LOST));
                }
                if let Some(sub) = mapped
                    && !ancestor_roots.contains(&sub)
                {
                    events.push((sub, change::LOST));
                }
                continue;
            }
            if ev_flags & (USER_DROPPED | KERNEL_DROPPED) != 0 {
                for (_, root) in &target.roots {
                    events.push((root.clone(), change::LOST));
                }
                continue;
            }
        }
        let Some(path) = target.index_path(reported) else {
            continue;
        };
        let what = if ev_flags & RENAMED != 0 {
            change::NEW | change::GONE
        } else {
            let bit = |flag, bit| if ev_flags & flag != 0 { bit } else { 0 };
            bit(CREATED, change::NEW) | bit(REMOVED, change::GONE)
        };
        events.push((path, if what == 0 { change::EDITED } else { what }));
    }
    target.feed.report(events);
}
