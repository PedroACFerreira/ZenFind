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

#[repr(C)]
struct SourceContext {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    copy_description: *const c_void,
    equal: *const c_void,
    hash: *const c_void,
    schedule: *const c_void,
    cancel: *const c_void,
    perform: extern "C" fn(*mut c_void),
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: [usize; 5];
    static kCFRunLoopDefaultMode: Ref;
    fn CFStringCreateWithFileSystemRepresentation(alloc: Ref, path: *const c_char) -> Ref;
    fn CFArrayCreate(alloc: Ref, items: *const Ref, n: isize, callbacks: *const c_void) -> Ref;
    fn CFRetain(obj: Ref) -> Ref;
    fn CFRelease(obj: Ref);
    fn CFRunLoopGetCurrent() -> Ref;
    fn CFRunLoopRunInMode(mode: Ref, seconds: f64, return_after_source_handled: u8) -> i32;
    fn CFRunLoopStop(rl: Ref);
    fn CFRunLoopWakeUp(rl: Ref);
    fn CFRunLoopSourceCreate(alloc: Ref, order: isize, context: *const SourceContext) -> Ref;
    fn CFRunLoopAddSource(rl: Ref, source: Ref, mode: Ref);
    fn CFRunLoopRemoveSource(rl: Ref, source: Ref, mode: Ref);
    fn CFRunLoopSourceInvalidate(source: Ref);
    fn CFRunLoopSourceSignal(source: Ref);
}

extern "C" fn wake_perform(_: *mut c_void) {
    unsafe { CFRunLoopStop(CFRunLoopGetCurrent()) };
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
    fn FSEventStreamScheduleWithRunLoop(stream: Ref, run_loop: Ref, mode: Ref);
    fn FSEventStreamUnscheduleFromRunLoop(stream: Ref, run_loop: Ref, mode: Ref);
    fn FSEventStreamStart(stream: Ref) -> u8;
    fn FSEventStreamFlushSync(stream: Ref);
    fn FSEventStreamStop(stream: Ref);
    fn FSEventStreamInvalidate(stream: Ref);
    fn FSEventStreamRelease(stream: Ref);
}

const SINCE_NOW: u64 = u64::MAX;
const LATENCY: f64 = 0.05;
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
    stop: AtomicBool,
    flush_req: AtomicU64,
    flush_done: Mutex<u64>,
    flush_cv: Condvar,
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

struct SendPtr(Ref);
unsafe impl Send for SendPtr {}

pub(super) struct Watch {
    run_loop: Ref,
    wake_src: Ref,
    target: *mut Target,
    thread: Option<thread::JoinHandle<()>>,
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
            stop: AtomicBool::new(false),
            flush_req: AtomicU64::new(0),
            flush_done: Mutex::new(0),
            flush_cv: Condvar::new(),
        }));
        let context = Context {
            version: 0,
            info: target.cast(),
            retain: std::ptr::null(),
            release: std::ptr::null(),
            describe: std::ptr::null(),
        };
        let stream = unsafe {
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
            stream
        };

        // Apple's FSEvents contract requires `FSEventStreamFlushSync` to run on a stream scheduled
        // with a `CFRunLoop` (calling it against a dispatch-queue stream deadlocks inside FSEvents).
        let (tx, rx) = std::sync::mpsc::sync_channel::<Option<(SendPtr, SendPtr)>>(1);
        let stream_send = SendPtr(stream);
        let target_addr = target as usize;
        let handle = thread::Builder::new()
            .name("zenfind-fsevents".into())
            .spawn(move || unsafe {
                let _ = &stream_send;
                let stream = stream_send.0;
                let target = &*(target_addr as *const Target);
                let rl = CFRunLoopGetCurrent();
                if rl.is_null() {
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                    let _ = tx.send(None);
                    return;
                }
                let src_ctx = SourceContext {
                    version: 0,
                    info: std::ptr::null_mut(),
                    retain: std::ptr::null(),
                    release: std::ptr::null(),
                    copy_description: std::ptr::null(),
                    equal: std::ptr::null(),
                    hash: std::ptr::null(),
                    schedule: std::ptr::null(),
                    cancel: std::ptr::null(),
                    perform: wake_perform,
                };
                let src = CFRunLoopSourceCreate(std::ptr::null_mut(), 0, &src_ctx);
                if src.is_null() {
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                    let _ = tx.send(None);
                    return;
                }
                let rl = CFRetain(rl);
                CFRunLoopAddSource(rl, src, kCFRunLoopDefaultMode);
                FSEventStreamScheduleWithRunLoop(stream, rl, kCFRunLoopDefaultMode);
                if FSEventStreamStart(stream) == 0 {
                    FSEventStreamUnscheduleFromRunLoop(stream, rl, kCFRunLoopDefaultMode);
                    CFRunLoopRemoveSource(rl, src, kCFRunLoopDefaultMode);
                    CFRunLoopSourceInvalidate(src);
                    CFRelease(src);
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                    CFRelease(rl);
                    let _ = tx.send(None);
                    return;
                }
                let rl_watch = CFRetain(rl);
                let src_watch = CFRetain(src);
                if tx
                    .send(Some((SendPtr(rl_watch), SendPtr(src_watch))))
                    .is_err()
                {
                    CFRelease(src_watch);
                    CFRelease(rl_watch);
                }

                let mut done_now = 0u64;
                while !target.stop.load(Ordering::Acquire) {
                    loop {
                        let req = target.flush_req.load(Ordering::Acquire);
                        if req <= done_now || target.stop.load(Ordering::Acquire) {
                            break;
                        }
                        FSEventStreamFlushSync(stream);
                        done_now = req;
                        let mut done = target.flush_done.lock().unwrap();
                        if req > *done {
                            *done = req;
                        }
                        target.flush_cv.notify_all();
                    }
                    if target.stop.load(Ordering::Acquire) {
                        break;
                    }
                    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 2.0, 1);
                }

                FSEventStreamStop(stream);
                FSEventStreamUnscheduleFromRunLoop(stream, rl, kCFRunLoopDefaultMode);
                CFRunLoopRemoveSource(rl, src, kCFRunLoopDefaultMode);
                CFRunLoopSourceInvalidate(src);
                CFRelease(src);
                FSEventStreamInvalidate(stream);
                FSEventStreamRelease(stream);
                target.flush_cv.notify_all();
                CFRelease(rl);
            })
            .ok();

        let Some(handle) = handle else {
            unsafe {
                FSEventStreamInvalidate(stream);
                FSEventStreamRelease(stream);
                drop(Box::from_raw(target));
            }
            return None;
        };

        match rx.recv() {
            Ok(Some((SendPtr(run_loop), SendPtr(wake_src)))) => Some(Self {
                run_loop,
                wake_src,
                target,
                thread: Some(handle),
            }),
            _ => {
                let _ = handle.join();
                unsafe { drop(Box::from_raw(target)) };
                None
            }
        }
    }
}

impl ChangeSource for Watch {
    fn flush(&self) -> bool {
        if self.run_loop.is_null() || self.wake_src.is_null() || self.target.is_null() {
            return false;
        }
        unsafe {
            let target = &*self.target;
            if target.stop.load(Ordering::Acquire) || !target.healthy.load(Ordering::Acquire) {
                return false;
            }
            let ticket = target.flush_req.fetch_add(1, Ordering::AcqRel) + 1;
            let dl = Instant::now() + Duration::from_secs(2);
            let mut done = target.flush_done.lock().unwrap();
            while *done < ticket
                && !target.stop.load(Ordering::Acquire)
                && target.healthy.load(Ordering::Acquire)
            {
                CFRunLoopSourceSignal(self.wake_src);
                CFRunLoopWakeUp(self.run_loop);
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let (next_done, _) = target
                    .flush_cv
                    .wait_timeout(done, rem.min(Duration::from_millis(50)))
                    .unwrap();
                done = next_done;
            }
            *done >= ticket
                && target.healthy.load(Ordering::Acquire)
                && target.feed.queue.lock().unwrap().is_some()
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        unsafe {
            let target = &*self.target;
            target.stop.store(true, Ordering::Release);
            if !self.run_loop.is_null() && !self.wake_src.is_null() {
                CFRunLoopSourceSignal(self.wake_src);
                CFRunLoopWakeUp(self.run_loop);
            }
            target.flush_cv.notify_all();
            if let Some(h) = self.thread.take() {
                let _ = h.join();
            }
            if !self.wake_src.is_null() {
                CFRelease(self.wake_src);
                self.wake_src = std::ptr::null_mut();
            }
            if !self.run_loop.is_null() {
                CFRelease(self.run_loop);
                self.run_loop = std::ptr::null_mut();
            }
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
        // Only `ROOT_CHANGED` permanently invalidates the watched root descriptor; transient
        // `USER_DROPPED | KERNEL_DROPPED` bursts report `change::LOST` below while keeping the
        // live `FSEventStream` usable once the catch-up rescan completes.
        if ev_flags & ROOT_CHANGED != 0 {
            target.healthy.store(false, Ordering::Release);
        }
        if ev_flags & (LOST_OR_ROOT_FLAGS | MOUNT_OR_UNMOUNT) != 0 {
            let ancestor_roots = target.roots_covered_by_ancestor(reported);
            let mapped = target.index_path(reported);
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
