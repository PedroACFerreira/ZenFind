//! Native outbound OS file Drag-and-Drop (`text/uri-list` + `x-special/gnome-copied-files`):
//! - **Wayland (`wl_data_device::start_drag`):** Attaches to `eframe`/`winit`'s `wl_display` via
//!   `smithay-client-toolkit`, tracks the active seat's implicit pointer-press grab serial and
//!   origin `WlSurface`, renders a crisp premultiplied-ARGB8888 floating badge `WlSurface`, and
//!   streams RFC 2483 `file://` URIs to Slack, browsers, file managers, terminals, and XWayland apps.
//! - **X11 (`XDND v5`):** Dedicated `x11rb` initiator fallback for pure X11 sessions.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use calloop::channel::{self as cl_chan, Sender as LoopSender};
use calloop::{EventLoop, LoopHandle, PostAction};
use calloop_wayland_source::WaylandSource;
use raw_window_handle::{HasDisplayHandle, HasWindowHandle, RawDisplayHandle, RawWindowHandle};
use sctk::data_device_manager::data_device::{DataDevice, DataDeviceHandler};
use sctk::data_device_manager::data_offer::{DataOfferHandler, DragOffer};
use sctk::data_device_manager::data_source::{CopyPasteSource, DataSourceHandler, DragSource};
use sctk::data_device_manager::{DataDeviceManagerState, WritePipe};
use sctk::registry::{ProvidesRegistryState, RegistryState};
use sctk::seat::pointer::{PointerData, PointerEvent, PointerEventKind, PointerHandler};
use sctk::seat::{Capability, SeatHandler, SeatState};
use sctk::{
    delegate_data_device, delegate_pointer, delegate_registry, delegate_seat, registry_handlers,
};
use smithay_client_toolkit as sctk;
use wayland_backend::client::{Backend, ObjectId};
use wayland_client::globals::registry_queue_init;
use wayland_client::protocol::wl_buffer::WlBuffer;
use wayland_client::protocol::wl_compositor::WlCompositor;
use wayland_client::protocol::wl_data_device::WlDataDevice;
use wayland_client::protocol::wl_data_device_manager::DndAction;
use wayland_client::protocol::wl_data_source::WlDataSource;
use wayland_client::protocol::wl_keyboard::{self, WlKeyboard};
use wayland_client::protocol::wl_pointer::WlPointer;
use wayland_client::protocol::wl_seat::WlSeat;
use wayland_client::protocol::wl_shm::{self, WlShm};
use wayland_client::protocol::wl_shm_pool::WlShmPool;
use wayland_client::protocol::wl_surface::WlSurface;
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, delegate_noop};

use crate::desktop::{
    percent_encode_uri_bytes, record_test_clipboard_files, record_test_clipboard_png,
    record_test_drag,
};

pub const MIME_URI_LIST: &str = "text/uri-list";
pub const MIME_GNOME_COPIED: &str = "x-special/gnome-copied-files";
pub const MIME_PLAIN_UTF8: &str = "text/plain;charset=utf-8";
pub const MIME_UTF8_STRING: &str = "UTF8_STRING";
pub const MIME_STRING: &str = "STRING";
pub const MIME_IMAGE_PNG: &str = "image/png";

const DND_MIMES: [&str; 2] = [MIME_URI_LIST, MIME_GNOME_COPIED];
const FILE_CLIP_MIMES: [&str; 5] = [
    MIME_URI_LIST,
    MIME_GNOME_COPIED,
    MIME_PLAIN_UTF8,
    MIME_UTF8_STRING,
    MIME_STRING,
];
const PNG_CLIP_MIMES: [&str; 1] = [MIME_IMAGE_PNG];
const DND_THREAD_STACK_BYTES: usize = 512 * 1024;

fn spawn_dnd_thread(
    name: &str,
    f: impl FnOnce() + Send + 'static,
) -> std::io::Result<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name(name.into())
        .stack_size(DND_THREAD_STACK_BYTES)
        .spawn(f)
}

fn retain_abs_paths(paths: Vec<String>, empty_err: &'static str) -> Result<Vec<String>, String> {
    let valid: Vec<String> = paths
        .into_iter()
        .filter(|p| Path::new(p).is_absolute())
        .collect();
    if valid.is_empty() {
        Err(empty_err.into())
    } else {
        Ok(valid)
    }
}

/// Encode absolute filesystem paths as an RFC 2483 `text/uri-list` payload (`file:///...\r\n`).
pub fn encode_uri_list(paths: &[String]) -> Vec<u8> {
    let mut out = String::with_capacity(paths.len() * 64);
    for p in paths.iter().map(Path::new).filter(|p| p.is_absolute()) {
        out.push_str("file://");
        percent_encode_uri_bytes(p.as_os_str().as_bytes(), &mut out);
        out.push_str("\r\n");
    }
    out.into_bytes()
}

/// Encode absolute filesystem paths as `x-special/gnome-copied-files` (`copy\nfile:///...`).
pub fn encode_gnome_copied_files(paths: &[String]) -> Vec<u8> {
    let mut out = String::from("copy");
    let mut any = false;
    for p in paths.iter().map(Path::new).filter(|p| p.is_absolute()) {
        any = true;
        out.push_str("\nfile://");
        percent_encode_uri_bytes(p.as_os_str().as_bytes(), &mut out);
    }
    if any { out.into_bytes() } else { Vec::new() }
}

fn pump_nonblocking_write(
    file: &mut impl Write,
    payload: &[u8],
    written: &mut usize,
) -> PostAction {
    loop {
        match file.write(&payload[*written..]) {
            Ok(0) => return PostAction::Remove,
            Ok(n) if *written + n >= payload.len() => return PostAction::Remove,
            Ok(n) => *written += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return PostAction::Continue,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return PostAction::Remove,
        }
    }
}

#[derive(Clone)]
pub struct DragRequest {
    pub paths: Vec<String>,
    pub badge_label: String,
    pub is_dir: bool,
    pub dark: bool,
}

pub enum DragBackend {
    Wayland(WaylandDragOut),
    X11(X11DragOut),
    Headless,
}

pub struct DragOutManager {
    backend: DragBackend,
}

impl Default for DragOutManager {
    fn default() -> Self {
        Self {
            backend: DragBackend::Headless,
        }
    }
}

impl DragOutManager {
    pub fn from_creation_context(cc: &eframe::CreationContext<'_>) -> Self {
        let Ok(dh) = cc.display_handle() else {
            return Self::default();
        };
        match dh.as_raw() {
            RawDisplayHandle::Wayland(wdh) => {
                if let Some(wl) =
                    unsafe { WaylandDragOut::from_foreign_display(wdh.display.as_ptr()) }
                {
                    return Self {
                        backend: DragBackend::Wayland(wl),
                    };
                }
            }
            RawDisplayHandle::Xlib(_) | RawDisplayHandle::Xcb(_) => {
                let own_window = cc.window_handle().ok().and_then(|wh| match wh.as_raw() {
                    RawWindowHandle::Xlib(w) => u32::try_from(w.window).ok(),
                    RawWindowHandle::Xcb(w) => Some(w.window.get()),
                    _ => None,
                });
                return Self {
                    backend: DragBackend::X11(X11DragOut::new(own_window)),
                };
            }
            _ => {}
        }
        Self::default()
    }

    pub fn start_drag(&self, req: DragRequest) -> Result<(), String> {
        let paths = retain_abs_paths(req.paths, "No valid file paths to drag")?;
        let _ = record_test_drag(&paths);
        let clean_req = DragRequest { paths, ..req };
        match &self.backend {
            DragBackend::Wayland(wl) => wl.start_drag(clean_req),
            DragBackend::X11(x11) => x11.start_drag(clean_req),
            DragBackend::Headless => Ok(()),
        }
    }

    pub fn copy_files(&self, paths: Vec<String>) -> Result<(), String> {
        let valid_paths = retain_abs_paths(paths, "No valid file paths to copy")?;
        let _ = record_test_clipboard_files(&valid_paths);
        self.set_clipboard(
            ClipboardPayload::from_paths(&valid_paths, "No valid file URIs to copy")?,
            "Timed out setting Wayland file clipboard",
            "X11 clipboard worker",
        )
    }

    pub fn copy_image_png(&self, png_bytes: Vec<u8>) -> Result<(), String> {
        if png_bytes.is_empty() {
            return Err("Empty image buffer".into());
        }
        let _ = record_test_clipboard_png(png_bytes.len());
        self.set_clipboard(
            ClipboardPayload::ImagePng(Arc::from(png_bytes)),
            "Timed out setting Wayland image clipboard",
            "X11 image clipboard worker",
        )
    }

    fn set_clipboard(
        &self,
        payload: ClipboardPayload,
        wl_timeout_msg: &'static str,
        x11_label: &'static str,
    ) -> Result<(), String> {
        match &self.backend {
            DragBackend::Wayland(wl) => wl.set_clipboard(payload, wl_timeout_msg),
            DragBackend::X11(x11) => x11.set_clipboard(payload, x11_label),
            DragBackend::Headless => Ok(()),
        }
    }
}

#[derive(Clone)]
enum ClipboardPayload {
    Files {
        uri_list: Arc<[u8]>,
        gnome_list: Arc<[u8]>,
        plain_text: Arc<[u8]>,
    },
    ImagePng(Arc<[u8]>),
}

impl ClipboardPayload {
    fn from_paths(paths: &[String], empty_err: &'static str) -> Result<Self, String> {
        let uri = encode_uri_list(paths);
        if uri.is_empty() {
            return Err(empty_err.into());
        }
        Ok(Self::Files {
            uri_list: Arc::from(uri),
            gnome_list: Arc::from(encode_gnome_copied_files(paths)),
            plain_text: Arc::from(paths.join("\n").into_bytes()),
        })
    }

    fn mimes(&self) -> &'static [&'static str] {
        match self {
            Self::Files { .. } => &FILE_CLIP_MIMES,
            Self::ImagePng(_) => &PNG_CLIP_MIMES,
        }
    }

    fn max_mime_bytes(&self) -> usize {
        match self {
            Self::Files {
                uri_list,
                gnome_list,
                plain_text,
            } => uri_list.len().max(gnome_list.len()).max(plain_text.len()),
            Self::ImagePng(bytes) => bytes.len(),
        }
    }

    fn resolve_mime(&self, mime: &str) -> Option<Arc<[u8]>> {
        match self {
            Self::Files {
                uri_list,
                gnome_list,
                plain_text,
            } => {
                if mime == MIME_GNOME_COPIED {
                    Some(Arc::clone(gnome_list))
                } else if mime == MIME_URI_LIST || mime.starts_with("text/uri-list") {
                    Some(Arc::clone(uri_list))
                } else if matches!(mime, MIME_PLAIN_UTF8 | MIME_UTF8_STRING | MIME_STRING)
                    || mime.starts_with("text/plain")
                {
                    Some(Arc::clone(plain_text))
                } else {
                    None
                }
            }
            Self::ImagePng(bytes) => (mime == MIME_IMAGE_PNG).then(|| Arc::clone(bytes)),
        }
    }
}

// ============================================================================
// 1. Wayland `wl_data_device::start_drag` & `set_selection` Engine
// ============================================================================

type Qh = QueueHandle<WaylandDndState>;

enum WaylandCmd {
    StartDrag {
        req: DragRequest,
        reply: SyncSender<Result<(), String>>,
    },
    SetClipboard {
        payload: ClipboardPayload,
        reply: SyncSender<Result<(), String>>,
    },
    Exit,
}

pub struct WaylandDragOut {
    tx: LoopSender<WaylandCmd>,
    exit_rx: mpsc::Receiver<()>,
    thread: Option<thread::JoinHandle<()>>,
}

impl WaylandDragOut {
    /// Attach to an existing Wayland `wl_display` owned by `winit`/`eframe`.
    ///
    /// # Safety
    /// `display_ptr` must be a valid `*mut wl_display` that outlives `WaylandDragOut`.
    pub unsafe fn from_foreign_display(display_ptr: *mut c_void) -> Option<Self> {
        if display_ptr.is_null() {
            return None;
        }
        let backend = unsafe { Backend::from_foreign_display(display_ptr.cast()) };
        Self::from_connection(Connection::from_backend(backend))
    }

    pub fn from_connection(conn: Connection) -> Option<Self> {
        let (tx, rx) = cl_chan::channel::<WaylandCmd>();
        let (exit_tx, exit_rx) = mpsc::sync_channel(1);
        let thread = spawn_dnd_thread("zf-ui-dnd", move || {
            run_wayland_worker(conn, rx);
            let _ = exit_tx.send(());
        })
        .ok()?;
        Some(Self {
            tx,
            exit_rx,
            thread: Some(thread),
        })
    }

    fn send_cmd(
        &self,
        unavailable_msg: &'static str,
        timeout_msg: &'static str,
        make_cmd: impl FnOnce(SyncSender<Result<(), String>>) -> WaylandCmd,
    ) -> Result<(), String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(make_cmd(reply_tx))
            .map_err(|_| unavailable_msg.to_string())?;
        reply_rx
            .recv_timeout(Duration::from_millis(120))
            .map_err(|_| timeout_msg.to_string())?
    }

    pub fn start_drag(&self, req: DragRequest) -> Result<(), String> {
        self.send_cmd(
            "Wayland drag service is unavailable",
            "Timed out starting Wayland file drag",
            |reply| WaylandCmd::StartDrag { req, reply },
        )
    }

    fn set_clipboard(
        &self,
        payload: ClipboardPayload,
        timeout_msg: &'static str,
    ) -> Result<(), String> {
        self.send_cmd(
            "Wayland clipboard service is unavailable",
            timeout_msg,
            |reply| WaylandCmd::SetClipboard { payload, reply },
        )
    }
}

impl Drop for WaylandDragOut {
    fn drop(&mut self) {
        let _ = self.tx.send(WaylandCmd::Exit);
        if self
            .exit_rx
            .recv_timeout(Duration::from_millis(200))
            .is_ok()
            && let Some(h) = self.thread.take()
        {
            let _ = h.join();
        }
    }
}

struct DragIconResources {
    surface: WlSurface,
    buffer: WlBuffer,
    pool: WlShmPool,
}

impl Drop for DragIconResources {
    fn drop(&mut self) {
        self.surface.destroy();
        self.buffer.destroy();
        self.pool.destroy();
    }
}

struct ActiveWaylandDrag {
    source: DragSource,
    payload: ClipboardPayload,
    _icon: Option<DragIconResources>,
    started_at: Instant,
}

struct ActiveWaylandClipboard {
    source: CopyPasteSource,
    payload: ClipboardPayload,
}

#[derive(Default)]
struct SeatTrack {
    pointer: Option<WlPointer>,
    keyboard: Option<WlKeyboard>,
    data_device: Option<DataDevice>,
    current_surface: Option<WlSurface>,
    press_surface: Option<WlSurface>,
    press_serial: Option<u32>,
    last_input_serial: u32,
}

impl SeatTrack {
    fn with_device(data_device: Option<DataDevice>) -> Self {
        let mut s = Self::default();
        s.data_device = data_device;
        s
    }
    fn release_pointer(&mut self) {
        if let Some(p) = self.pointer.take()
            && p.version() >= 3
        {
            p.release();
        }
    }

    fn release_keyboard(&mut self) {
        if let Some(k) = self.keyboard.take()
            && k.version() >= 3
        {
            k.release();
        }
    }
}

impl Drop for SeatTrack {
    fn drop(&mut self) {
        self.release_pointer();
        self.release_keyboard();
    }
}

struct WaylandDndState {
    registry_state: RegistryState,
    seat_state: SeatState,
    compositor: Option<WlCompositor>,
    shm: Option<WlShm>,
    data_mgr: Option<DataDeviceManagerState>,
    conn: Connection,
    qh: Qh,
    loop_handle: LoopHandle<'static, Self>,
    seats: HashMap<ObjectId, SeatTrack>,
    latest_seat: Option<ObjectId>,
    active_drags: Vec<ActiveWaylandDrag>,
    active_clipboard: Option<ActiveWaylandClipboard>,
    exit: bool,
}

fn run_wayland_worker(conn: Connection, rx: cl_chan::Channel<WaylandCmd>) {
    let Ok((globals, event_queue)) = registry_queue_init::<WaylandDndState>(&conn) else {
        return;
    };
    let Ok(mut event_loop) = EventLoop::<WaylandDndState>::try_new() else {
        return;
    };
    let loop_handle = event_loop.handle();
    let qh = event_queue.handle();

    let Ok(data_mgr) = DataDeviceManagerState::bind(&globals, &qh) else {
        return;
    };
    // Bind `wl_compositor` and `wl_shm` directly without `OutputState` so we NEVER collide
    // with `winit`'s `WlOutput` user-data on the shared foreign `wl_display`!
    let compositor = globals.bind::<WlCompositor, _, _>(&qh, 1..=4, ()).ok();
    let shm = globals.bind::<WlShm, _, _>(&qh, 1..=1, ()).ok();

    let seat_state = SeatState::new(&globals, &qh);
    #[allow(clippy::mutable_key_type)]
    let mut seats = HashMap::new();
    for seat in seat_state.seats() {
        seats.insert(
            seat.id(),
            SeatTrack::with_device(Some(data_mgr.get_data_device(&qh, &seat))),
        );
    }

    let mut state = WaylandDndState {
        registry_state: RegistryState::new(&globals),
        seat_state,
        compositor,
        shm,
        data_mgr: Some(data_mgr),
        conn: conn.clone(),
        qh,
        loop_handle: loop_handle.clone(),
        seats,
        latest_seat: None,
        active_drags: Vec::new(),
        active_clipboard: None,
        exit: false,
    };

    let _ = loop_handle.insert_source(rx, |evt, _, st| {
        if let cl_chan::Event::Msg(cmd) = evt {
            match cmd {
                WaylandCmd::StartDrag { req, reply } => {
                    let _ = reply.send(st.handle_start_drag(req));
                }
                WaylandCmd::SetClipboard { payload, reply } => {
                    let _ = reply.send(st.install_clipboard_payload(payload));
                }
                WaylandCmd::Exit => st.exit = true,
            }
        }
    });

    if WaylandSource::new(conn, event_queue)
        .insert(loop_handle)
        .is_err()
    {
        return;
    }
    while !state.exit {
        if event_loop.dispatch(None, &mut state).is_err() {
            break;
        }
    }
}

impl WaylandDndState {
    fn find_seat(&self, pred: impl Fn(&SeatTrack) -> bool) -> Option<&SeatTrack> {
        self.latest_seat
            .as_ref()
            .and_then(|id| self.seats.get(id))
            .filter(|s| pred(s))
            .or_else(|| self.seats.values().find(|s| pred(s)))
    }

    fn find_seat_id(&self, pred: impl Fn(&SeatTrack) -> bool) -> Option<ObjectId> {
        self.latest_seat
            .as_ref()
            .filter(|id| self.seats.get(*id).is_some_and(&pred))
            .cloned()
            .or_else(|| {
                self.seats
                    .iter()
                    .find_map(|(id, s)| pred(s).then(|| id.clone()))
            })
    }

    fn prepare_drag_icon(&self, req: &DragRequest) -> Option<(DragIconResources, i32, i32)> {
        let (comp, shm) = (self.compositor.as_ref()?, self.shm.as_ref()?);
        let (w, h, pixels) =
            render_drag_pill_argb8888(&req.badge_label, req.paths.len(), req.is_dir, req.dark);
        let (pool, buffer) = create_shm_icon_buffer(shm, &self.qh, w, h, &pixels)?;
        let surface = comp.create_surface(&self.qh, ());
        Some((
            DragIconResources {
                surface,
                buffer,
                pool,
            },
            w as i32,
            h as i32,
        ))
    }

    fn handle_start_drag(&mut self, req: DragRequest) -> Result<(), String> {
        if self.data_mgr.is_none() {
            return Err("Wayland data device manager unavailable".into());
        }
        let payload = ClipboardPayload::from_paths(&req.paths, "No valid file URIs to drag")?;
        let seat_id = self
            .find_seat_id(|s| s.press_serial.is_some())
            .ok_or_else(|| {
                "Hold left mouse button on an item and drag to move it out".to_string()
            })?;
        let (origin, serial) = {
            let seat = self.seats.get_mut(&seat_id).ok_or_else(|| {
                "Hold left mouse button on an item and drag to move it out".to_string()
            })?;
            if seat.data_device.is_none() {
                return Err("Wayland data device unavailable on seat".into());
            }
            let origin = seat
                .press_surface
                .clone()
                .or_else(|| seat.current_surface.clone())
                .ok_or_else(|| "Origin window surface unavailable for drag".to_string())?;
            let serial = seat.press_serial.take().ok_or_else(|| {
                "Hold left mouse button on an item and drag to move it out".to_string()
            })?;
            seat.press_surface = None;
            (origin, serial)
        };

        // Prune only stale old drags so an in-flight drop transfer can finish streaming cleanly.
        let now = Instant::now();
        self.active_drags
            .retain(|d| now.saturating_duration_since(d.started_at) < Duration::from_secs(60));
        while self.active_drags.len() >= 8 {
            self.active_drags.remove(0);
        }

        let icon_res = self.prepare_drag_icon(&req).map(|(ic, w, h)| {
            ic.surface.attach(Some(&ic.buffer), 0, 0);
            ic.surface.damage(0, 0, w, h);
            ic.surface.commit();
            ic
        });
        let mgr = self
            .data_mgr
            .as_ref()
            .ok_or_else(|| "Wayland data device manager unavailable".to_string())?;
        let data_device = self.seats[&seat_id]
            .data_device
            .as_ref()
            .ok_or_else(|| "Wayland data device unavailable on seat".to_string())?;
        let source = mgr.create_drag_and_drop_source(&self.qh, DND_MIMES, DndAction::Copy);
        source.start_drag(
            data_device,
            &origin,
            icon_res.as_ref().map(|ic| &ic.surface),
            serial,
        );

        let _ = self.conn.flush();
        self.active_drags.push(ActiveWaylandDrag {
            source,
            payload,
            _icon: icon_res,
            started_at: now,
        });
        Ok(())
    }

    fn install_clipboard_payload(&mut self, payload: ClipboardPayload) -> Result<(), String> {
        let mgr = self
            .data_mgr
            .as_ref()
            .ok_or_else(|| "Wayland data device manager unavailable".to_string())?;
        let seat = self
            .find_seat(|s| s.last_input_serial != 0 && s.data_device.is_some())
            .or_else(|| self.find_seat(|s| s.data_device.is_some()))
            .ok_or_else(|| "Wayland seat unavailable for clipboard".to_string())?;
        let data_device = seat
            .data_device
            .as_ref()
            .ok_or_else(|| "Wayland data device unavailable".to_string())?;
        let serial = seat.last_input_serial;

        let source = mgr.create_copy_paste_source(&self.qh, payload.mimes().iter().copied());
        source.set_selection(data_device, serial);
        let _ = self.conn.flush();

        self.active_clipboard = Some(ActiveWaylandClipboard { source, payload });
        Ok(())
    }
}

impl SeatHandler for WaylandDndState {
    fn seat_state(&mut self) -> &mut SeatState {
        &mut self.seat_state
    }

    fn new_seat(&mut self, _: &Connection, qh: &Qh, seat: WlSeat) {
        let data_device = self.data_mgr.as_ref().map(|m| m.get_data_device(qh, &seat));
        self.seats
            .insert(seat.id(), SeatTrack::with_device(data_device));
    }

    fn new_capability(&mut self, _: &Connection, qh: &Qh, seat: WlSeat, capability: Capability) {
        let st = self.seats.entry(seat.id()).or_default();
        if st.data_device.is_none()
            && let Some(ref mgr) = self.data_mgr
        {
            st.data_device = Some(mgr.get_data_device(qh, &seat));
        }
        if capability == Capability::Pointer && st.pointer.is_none() {
            st.pointer = self.seat_state.get_pointer(qh, &seat).ok();
        }
        if capability == Capability::Keyboard && st.keyboard.is_none() {
            st.keyboard = Some(seat.get_keyboard(qh, seat.id()));
        }
    }

    fn remove_capability(&mut self, _: &Connection, _: &Qh, seat: WlSeat, capability: Capability) {
        if let Some(st) = self.seats.get_mut(&seat.id()) {
            match capability {
                Capability::Pointer => st.release_pointer(),
                Capability::Keyboard => st.release_keyboard(),
                _ => {}
            }
        }
    }

    fn remove_seat(&mut self, _: &Connection, _: &Qh, seat: WlSeat) {
        self.seats.remove(&seat.id());
    }
}

impl PointerHandler for WaylandDndState {
    fn pointer_frame(
        &mut self,
        _: &Connection,
        _: &Qh,
        pointer: &WlPointer,
        events: &[PointerEvent],
    ) {
        let Some(pdata) = pointer.data::<PointerData>() else {
            return;
        };
        let seat_id = pdata.seat().id();
        let Some(st) = self.seats.get_mut(&seat_id) else {
            return;
        };

        for ev in events {
            match ev.kind {
                PointerEventKind::Enter { serial, .. } => {
                    st.current_surface = Some(ev.surface.clone());
                    st.last_input_serial = serial;
                    self.latest_seat = Some(seat_id.clone());
                }
                PointerEventKind::Motion { .. } => {
                    st.current_surface = Some(ev.surface.clone());
                }
                PointerEventKind::Press { serial, button, .. } => {
                    st.last_input_serial = serial;
                    self.latest_seat = Some(seat_id.clone());
                    if button == 0x110 || button == 1 {
                        st.press_serial = Some(serial);
                        st.press_surface = Some(ev.surface.clone());
                        st.current_surface = Some(ev.surface.clone());
                    }
                }
                PointerEventKind::Release { serial, button, .. } => {
                    st.last_input_serial = serial;
                    if button == 0x110 || button == 1 {
                        st.press_serial = None;
                        st.press_surface = None;
                    }
                }
                PointerEventKind::Leave { .. } | PointerEventKind::Axis { .. } => {}
            }
        }
    }
}

impl DataDeviceHandler for WaylandDndState {
    fn enter(&mut self, _: &Connection, _: &Qh, _: &WlDataDevice, _: f64, _: f64, _: &WlSurface) {}
    fn leave(&mut self, _: &Connection, _: &Qh, _: &WlDataDevice) {}
    fn motion(&mut self, _: &Connection, _: &Qh, _: &WlDataDevice, _: f64, _: f64) {}
    fn drop_performed(&mut self, _: &Connection, _: &Qh, _: &WlDataDevice) {}
    fn selection(&mut self, _: &Connection, _: &Qh, _: &WlDataDevice) {}
}

impl DataOfferHandler for WaylandDndState {
    fn source_actions(&mut self, _: &Connection, _: &Qh, _: &mut DragOffer, _: DndAction) {}
    fn selected_action(&mut self, _: &Connection, _: &Qh, _: &mut DragOffer, _: DndAction) {}
}

impl DataSourceHandler for WaylandDndState {
    fn accept_mime(&mut self, _: &Connection, _: &Qh, _: &WlDataSource, _: Option<String>) {}

    fn send_request(
        &mut self,
        _: &Connection,
        _: &Qh,
        source: &WlDataSource,
        mime: String,
        write_pipe: WritePipe,
    ) {
        let payload_opt = self
            .active_drags
            .iter()
            .find(|d| d.source.inner() == source)
            .map(|d| &d.payload)
            .or_else(|| {
                self.active_clipboard
                    .as_ref()
                    .filter(|c| c.source.inner() == source)
                    .map(|c| &c.payload)
            })
            .and_then(|p| p.resolve_mime(&mime));

        let Some(payload) = payload_opt.filter(|p| !p.is_empty()) else {
            return;
        };
        if set_non_blocking(write_pipe.as_raw_fd()).is_err() {
            return;
        }
        let started_at = Instant::now();
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let finished_writer = Arc::clone(&finished);
        let mut written = 0usize;
        if let Ok(pipe_token) = self
            .loop_handle
            .insert_source(write_pipe, move |_, file, _| {
                if started_at.elapsed() >= Duration::from_secs(15) {
                    finished_writer.store(true, std::sync::atomic::Ordering::Relaxed);
                    return PostAction::Remove;
                }
                let action =
                    pump_nonblocking_write(unsafe { file.get_mut() }, &payload, &mut written);
                if matches!(action, PostAction::Remove) {
                    finished_writer.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                action
            })
        {
            let _ = self.loop_handle.insert_source(
                calloop::timer::Timer::from_duration(Duration::from_secs(15)),
                move |_, (), st| {
                    if !finished.swap(true, std::sync::atomic::Ordering::Relaxed) {
                        st.loop_handle.remove(pipe_token);
                    }
                    calloop::timer::TimeoutAction::Drop
                },
            );
        }
    }

    fn cancelled(&mut self, _: &Connection, _: &Qh, deleted: &WlDataSource) {
        self.active_drags.retain(|d| d.source.inner() != deleted);
        if self
            .active_clipboard
            .as_ref()
            .is_some_and(|c| c.source.inner() == deleted)
        {
            self.active_clipboard = None;
        }
    }

    fn dnd_dropped(&mut self, _: &Connection, _: &Qh, _: &WlDataSource) {}

    fn dnd_finished(&mut self, _: &Connection, _: &Qh, finished: &WlDataSource) {
        self.active_drags.retain(|d| d.source.inner() != finished);
    }

    fn action(&mut self, _: &Connection, _: &Qh, _: &WlDataSource, _: DndAction) {}
}

delegate_noop!(WaylandDndState: ignore WlCompositor);
delegate_noop!(WaylandDndState: ignore WlSurface);
delegate_noop!(WaylandDndState: ignore WlShm);
delegate_noop!(WaylandDndState: ignore WlShmPool);
delegate_noop!(WaylandDndState: ignore WlBuffer);

impl Dispatch<WlKeyboard, ObjectId> for WaylandDndState {
    fn event(
        state: &mut Self,
        _: &WlKeyboard,
        event: wl_keyboard::Event,
        seat_id: &ObjectId,
        _: &Connection,
        _: &Qh,
    ) {
        if let wl_keyboard::Event::Enter { serial, .. }
        | wl_keyboard::Event::Key { serial, .. }
        | wl_keyboard::Event::Modifiers { serial, .. } = event
            && let Some(st) = state.seats.get_mut(seat_id)
        {
            st.last_input_serial = serial;
            state.latest_seat = Some(seat_id.clone());
        }
    }
}

impl ProvidesRegistryState for WaylandDndState {
    registry_handlers![SeatState];

    fn registry(&mut self) -> &mut RegistryState {
        &mut self.registry_state
    }
}

delegate_seat!(WaylandDndState);
delegate_pointer!(WaylandDndState);
delegate_data_device!(WaylandDndState);
delegate_registry!(WaylandDndState);

fn create_shm_icon_buffer(
    shm: &WlShm,
    qh: &Qh,
    w: usize,
    h: usize,
    pixels: &[u8],
) -> Option<(WlShmPool, WlBuffer)> {
    use std::os::unix::io::{AsFd, FromRawFd, OwnedFd};

    let raw_fd = unsafe { libc::memfd_create(c"zf-dnd-icon".as_ptr(), libc::MFD_CLOEXEC) };
    if raw_fd < 0 {
        return None;
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(raw_fd) };
    file.write_all(pixels).ok()?;
    file.flush().ok()?;
    let fd = OwnedFd::from(file);
    let pool = shm.create_pool(fd.as_fd(), pixels.len() as i32, qh, ());
    let buffer = pool.create_buffer(
        0,
        w as i32,
        h as i32,
        (w * 4) as i32,
        wl_shm::Format::Argb8888,
        qh,
        (),
    );
    Some((pool, buffer))
}

fn set_non_blocking(raw_fd: RawFd) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// ============================================================================
// 2. X11 XDND v5 Fallback Initiator
// ============================================================================

pub struct X11DragOut {
    own_window: Option<u32>,
}

fn validate_x11_clipboard_payload(payload: &ClipboardPayload, is_drag: bool) -> Result<(), String> {
    let bytes = payload.max_mime_bytes();
    if bytes > X11_MAX_PROP_BYTES {
        let sz = zenfind_core::format_bytes(bytes as u64);
        return Err(if is_drag {
            format!("Drag selection ({sz}) exceeds 4 MiB X11 limit; drag fewer items at once")
        } else {
            match payload {
                ClipboardPayload::Files { .. } => format!(
                    "Clipboard selection ({sz}) exceeds 4 MiB X11 limit; copy fewer items at once"
                ),
                ClipboardPayload::ImagePng(_) => format!(
                    "Clipboard payload ({sz}) exceeds 4 MiB X11 limit; drag the file directly instead"
                ),
            }
        });
    }
    Ok(())
}

impl X11DragOut {
    pub fn new(own_window: Option<u32>) -> Self {
        Self { own_window }
    }

    pub fn start_drag(&self, req: DragRequest) -> Result<(), String> {
        let payload = ClipboardPayload::from_paths(&req.paths, "No valid file URIs to drag")?;
        validate_x11_clipboard_payload(&payload, true)?;
        let skip_win = self.own_window;
        spawn_dnd_thread("zf-ui-x11-dnd", move || {
            let _ = run_x11_xdnd_session(skip_win, payload);
        })
        .map(|_| ())
        .map_err(|e| format!("Failed to spawn X11 drag worker: {e}"))
    }

    fn set_clipboard(
        &self,
        payload: ClipboardPayload,
        worker_label: &'static str,
    ) -> Result<(), String> {
        validate_x11_clipboard_payload(&payload, false)?;
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        spawn_dnd_thread("zf-ui-x11-clip", move || {
            let _ = run_x11_clipboard_owner(payload, Some(ready_tx));
        })
        .map_err(|e| format!("Failed to spawn {worker_label}: {e}"))?;
        ready_rx
            .recv_timeout(Duration::from_millis(150))
            .map_err(|_| "Timed out acquiring X11 clipboard ownership".to_string())?
    }
}

fn intern_atoms<C: x11rb::connection::Connection, const N: usize>(
    conn: &C,
    names: [&[u8]; N],
) -> Result<[u32; N], Box<dyn std::error::Error>> {
    use x11rb::protocol::xproto::ConnectionExt as _;
    let cookies: Vec<_> = names
        .into_iter()
        .map(|n| conn.intern_atom(false, n))
        .collect::<Result<_, _>>()?;
    let mut out = [0u32; N];
    for (slot, cookie) in out.iter_mut().zip(cookies) {
        *slot = cookie.reply()?.atom;
    }
    Ok(out)
}

fn create_x11_selection_window<C: x11rb::connection::Connection>(
    conn: &C,
    root: u32,
    selection_atom: u32,
) -> Result<u32, Box<dyn std::error::Error>> {
    use x11rb::protocol::xproto::{ConnectionExt as _, CreateWindowAux, EventMask, WindowClass};

    let win = conn.generate_id()?;
    conn.create_window(
        x11rb::COPY_FROM_PARENT as u8,
        win,
        root,
        -100,
        -100,
        1,
        1,
        0,
        WindowClass::INPUT_ONLY,
        x11rb::COPY_FROM_PARENT,
        &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
    )?;
    conn.set_selection_owner(win, selection_atom, x11rb::CURRENT_TIME)?;
    conn.flush()?;
    Ok(win)
}

const X11_MAX_PROP_BYTES: usize = 4 * 1024 * 1024;

fn reply_x11_selection_request<'a, C: x11rb::connection::Connection>(
    conn: &C,
    req: &x11rb::protocol::xproto::SelectionRequestEvent,
    a_targets: u32,
    offered_targets: &[u32],
    resolve_payload: impl FnOnce(u32) -> Option<&'a [u8]>,
) {
    use x11rb::protocol::xproto::{
        AtomEnum, ConnectionExt as _, EventMask, PropMode, SelectionNotifyEvent,
    };
    use x11rb::wrapper::ConnectionExt as _;

    let prop = if req.property == u32::from(AtomEnum::NONE) {
        req.target
    } else {
        req.property
    };
    let max_bytes = X11_MAX_PROP_BYTES.min(conn.maximum_request_bytes().saturating_sub(64));
    let mut reply_prop = prop;
    if req.target == a_targets {
        if conn
            .change_property32(
                PropMode::REPLACE,
                req.requestor,
                prop,
                AtomEnum::ATOM,
                offered_targets,
            )
            .is_err()
        {
            reply_prop = u32::from(AtomEnum::NONE);
        }
    } else if let Some(bytes) = resolve_payload(req.target).filter(|b| b.len() <= max_bytes) {
        if conn
            .change_property8(PropMode::REPLACE, req.requestor, prop, req.target, bytes)
            .is_err()
        {
            reply_prop = u32::from(AtomEnum::NONE);
        }
    } else {
        reply_prop = u32::from(AtomEnum::NONE);
    }
    let notify = SelectionNotifyEvent {
        response_type: x11rb::protocol::xproto::SELECTION_NOTIFY_EVENT,
        sequence: 0,
        time: req.time,
        requestor: req.requestor,
        selection: req.selection,
        target: req.target,
        property: reply_prop,
    };
    let _ = conn.send_event(false, req.requestor, EventMask::NO_EVENT, notify);
    let _ = conn.flush();
}

fn run_x11_clipboard_owner(
    payload: ClipboardPayload,
    ready: Option<SyncSender<Result<(), String>>>,
) -> Result<(), Box<dyn std::error::Error>> {
    use x11rb::connection::Connection as _;
    use x11rb::protocol::Event;
    use x11rb::protocol::xproto::ConnectionExt as _;

    let setup_res = (|| -> Result<_, Box<dyn std::error::Error>> {
        let (conn, screen_num) = x11rb::connect(None)?;
        let root = conn.setup().roots[screen_num].root;
        let [a_clipboard, a_targets] = intern_atoms(&conn, [b"CLIPBOARD", b"TARGETS"])?;
        let mimes = payload.mimes();
        let mut target_atoms = Vec::with_capacity(mimes.len() + 1);
        target_atoms.push(a_targets);
        for &m in mimes {
            target_atoms.push(conn.intern_atom(false, m.as_bytes())?.reply()?.atom);
        }
        let win = create_x11_selection_window(&conn, root, a_clipboard)?;
        Ok((conn, a_clipboard, a_targets, mimes, target_atoms, win))
    })();

    let (conn, a_clipboard, a_targets, mimes, target_atoms, win) = match setup_res {
        Ok(ok) => {
            if let Some(tx) = ready {
                let _ = tx.send(Ok(()));
            }
            ok
        }
        Err(e) => {
            if let Some(tx) = ready {
                let _ = tx.send(Err(format!("X11 clipboard unavailable: {e}")));
            }
            return Err(e);
        }
    };

    while let Ok(ev) = conn.wait_for_event() {
        match ev {
            Event::SelectionClear(_) => break,
            Event::SelectionRequest(req) if req.selection == a_clipboard => {
                let resolved = mimes
                    .iter()
                    .zip(&target_atoms[1..])
                    .find_map(|(&m, &atom)| (atom == req.target).then(|| payload.resolve_mime(m)))
                    .flatten();
                reply_x11_selection_request(&conn, &req, a_targets, &target_atoms, |_| {
                    resolved.as_deref()
                });
            }
            _ => {}
        }
    }
    let _ = conn.destroy_window(win);
    let _ = conn.flush();
    Ok(())
}

fn run_x11_xdnd_session(
    skip_win: Option<u32>,
    payload: ClipboardPayload,
) -> Result<(), Box<dyn std::error::Error>> {
    use x11rb::connection::Connection as _;
    use x11rb::protocol::Event;
    use x11rb::protocol::xproto::{
        ClientMessageData, ClientMessageEvent, ConnectionExt as _, EventMask, KeyButMask,
    };

    let (conn, screen_num) = x11rb::connect(None)?;
    let root = conn.setup().roots[screen_num].root;
    let [
        a_xdnd_selection,
        a_xdnd_aware,
        a_xdnd_proxy,
        a_xdnd_enter,
        a_xdnd_position,
        a_xdnd_status,
        a_xdnd_leave,
        a_xdnd_drop,
        a_xdnd_finished,
        a_xdnd_action_copy,
        a_targets,
        a_uri_list,
        a_gnome,
    ] = intern_atoms(
        &conn,
        [
            b"XdndSelection",
            b"XdndAware",
            b"XdndProxy",
            b"XdndEnter",
            b"XdndPosition",
            b"XdndStatus",
            b"XdndLeave",
            b"XdndDrop",
            b"XdndFinished",
            b"XdndActionCopy",
            b"TARGETS",
            MIME_URI_LIST.as_bytes(),
            MIME_GNOME_COPIED.as_bytes(),
        ],
    )?;

    struct X11WindowDestroyGuard<'a, C: x11rb::connection::Connection>(&'a C, u32);
    impl<C: x11rb::connection::Connection> Drop for X11WindowDestroyGuard<'_, C> {
        fn drop(&mut self) {
            let _ = self.0.destroy_window(self.1);
            let _ = self.0.flush();
        }
    }

    let src_win = create_x11_selection_window(&conn, root, a_xdnd_selection)?;
    let _src_win_guard = X11WindowDestroyGuard(&conn, src_win);
    let dnd_targets = [a_targets, a_uri_list, a_gnome];
    let mut current_target: Option<(u32, u32)> = None;
    let mut target_accepted = false;
    // A target answers every position we send; a quick drop can come before that answer does.
    let mut awaiting_status = false;
    let mut released_at: Option<Instant> = None;
    let mut last_pos: Option<(i16, i16)> = None;
    let deadline = Instant::now() + Duration::from_secs(30);

    let send_msg = |target: u32, ty: u32, d: [u32; 5]| -> Result<(), Box<dyn std::error::Error>> {
        let ev = ClientMessageEvent {
            response_type: x11rb::protocol::xproto::CLIENT_MESSAGE_EVENT,
            format: 32,
            sequence: 0,
            window: target,
            type_: ty,
            data: ClientMessageData::from(d),
        };
        conn.send_event(false, target, EventMask::NO_EVENT, ev)?;
        conn.flush()?;
        Ok(())
    };

    let answer_selection = |ev: x11rb::protocol::xproto::SelectionRequestEvent| {
        let resolved = if ev.target == a_uri_list {
            payload.resolve_mime(MIME_URI_LIST)
        } else if ev.target == a_gnome {
            payload.resolve_mime(MIME_GNOME_COPIED)
        } else {
            None
        };
        reply_x11_selection_request(&conn, &ev, a_targets, &dnd_targets, |_| resolved.as_deref());
    };

    while Instant::now() < deadline {
        while let Some(ev) = conn.poll_for_event()? {
            match ev {
                Event::SelectionRequest(req) => answer_selection(req),
                Event::ClientMessage(cm) if cm.type_ == a_xdnd_status => {
                    let d = cm.data.as_data32();
                    if current_target.is_some_and(|(w, _)| w == d[0]) {
                        awaiting_status = false;
                        target_accepted = (d[1] & 1) != 0;
                    }
                }
                Event::SelectionClear(_) => return Ok(()),
                _ => {}
            }
        }

        let qp = conn.query_pointer(root)?.reply()?;
        let pos = (qp.root_x, qp.root_y);
        if released_at.is_some() || !qp.mask.contains(KeyButMask::BUTTON1) {
            let since = released_at.get_or_insert_with(Instant::now);
            if awaiting_status && !target_accepted && since.elapsed() < Duration::from_millis(400) {
                thread::sleep(Duration::from_millis(8));
                continue;
            }
            if let Some((target, _)) = current_target.take() {
                if target_accepted {
                    send_msg(target, a_xdnd_drop, [src_win, 0, x11rb::CURRENT_TIME, 0, 0])?;
                    let post_deadline = Instant::now() + Duration::from_secs(3);
                    while Instant::now() < post_deadline {
                        match conn.poll_for_event()? {
                            Some(Event::SelectionRequest(req)) => answer_selection(req),
                            Some(Event::ClientMessage(cm)) if cm.type_ == a_xdnd_finished => break,
                            Some(Event::SelectionClear(_)) => break,
                            Some(_) => {}
                            None => thread::sleep(Duration::from_millis(8)),
                        }
                    }
                } else {
                    let _ = send_msg(target, a_xdnd_leave, [src_win, 0, 0, 0, 0]);
                }
            }
            break;
        }

        if last_pos != Some(pos) {
            last_pos = Some(pos);
            let found = find_xdnd_target(
                &conn,
                root,
                pos,
                (a_xdnd_aware, a_xdnd_proxy),
                src_win,
                skip_win,
            );
            if found.map(|(w, _)| w) != current_target.map(|(w, _)| w) {
                if let Some((old_w, _)) = current_target.take() {
                    let _ = send_msg(old_w, a_xdnd_leave, [src_win, 0, 0, 0, 0]);
                }
                (target_accepted, awaiting_status) = (false, false);
                if let Some((new_w, ver)) = found {
                    let v = ver.min(5);
                    send_msg(
                        new_w,
                        a_xdnd_enter,
                        [src_win, v << 24, a_uri_list, a_gnome, 0],
                    )?;
                    current_target = Some((new_w, v));
                }
            }
            if let Some((target, _)) = current_target {
                let packed_xy = ((pos.0.max(0) as u32) << 16) | (pos.1.max(0) as u32 & 0xFFFF);
                send_msg(
                    target,
                    a_xdnd_position,
                    [
                        src_win,
                        0,
                        packed_xy,
                        x11rb::CURRENT_TIME,
                        a_xdnd_action_copy,
                    ],
                )?;
                awaiting_status = true;
            }
        }
        thread::sleep(Duration::from_millis(8));
    }
    // Out of time with the button still down: tell the target the drag is over.
    if let Some((target, _)) = current_target {
        let _ = send_msg(target, a_xdnd_leave, [src_win, 0, 0, 0, 0]);
    }
    Ok(())
}

fn find_xdnd_target<C: x11rb::connection::Connection>(
    conn: &C,
    root: u32,
    (root_x, root_y): (i16, i16),
    (a_xdnd_aware, a_xdnd_proxy): (u32, u32),
    src_win: u32,
    skip_win: Option<u32>,
) -> Option<(u32, u32)> {
    use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _};

    let read_u32_prop = |win: u32, prop: u32| -> Option<u32> {
        conn.get_property(false, win, prop, AtomEnum::ANY, 0, 1)
            .ok()?
            .reply()
            .ok()?
            .value32()
            .and_then(|mut it| it.next())
    };

    let mut cur = root;
    for _ in 0..16 {
        if cur != root && cur != src_win && Some(cur) != skip_win {
            let target_win = read_u32_prop(cur, a_xdnd_proxy)
                .filter(|&p| {
                    p != 0
                        && p != src_win
                        && Some(p) != skip_win
                        && read_u32_prop(p, a_xdnd_proxy) == Some(p)
                })
                .unwrap_or(cur);
            if let Some(ver) = read_u32_prop(target_win, a_xdnd_aware).or_else(|| {
                (target_win != cur)
                    .then(|| read_u32_prop(cur, a_xdnd_aware))
                    .flatten()
            }) && ver >= 3
            {
                return Some((target_win, ver));
            }
        }
        let Ok(cookie) = conn.translate_coordinates(root, cur, root_x, root_y) else {
            break;
        };
        let Ok(tr) = cookie.reply() else {
            break;
        };
        if tr.child == 0 || tr.child == src_win || Some(tr.child) == skip_win {
            break;
        }
        cur = tr.child;
    }
    None
}

// ============================================================================
// 3. Crisp Floating Drag-Icon Pill (`wl_shm::Format::Argb8888`, Premultiplied)
// ============================================================================

pub fn render_drag_pill_argb8888(
    label: &str,
    count: usize,
    is_dir: bool,
    dark: bool,
) -> (usize, usize, Vec<u8>) {
    let text = if count > 1 {
        format!("{count} items")
    } else {
        badge_text(label, is_dir, 24)
    };
    let w = (36 + text.len() * 7 + 14).clamp(112, 244);
    let h = 30usize;
    let mut buf = vec![0u8; w * h * 4];

    let (bg, bd, ac, fg): ([u8; 3], [u8; 3], [u8; 3], [u8; 3]) = if dark {
        ([32, 32, 36], [72, 72, 80], [220, 168, 91], [244, 244, 245])
    } else {
        (
            [252, 251, 249],
            [206, 204, 198],
            [141, 87, 14],
            [28, 27, 25],
        )
    };

    for y in 0..h {
        for x in 0..w {
            let sd = rounded_rect_sdf(x as f32 + 0.5, y as f32 + 0.5, w as f32, h as f32, 7.0);
            if sd > 0.7 {
                continue;
            }
            let outer_cov = (0.7 - sd).clamp(0.0, 1.0);
            let border_t = (1.1 - (-sd).max(0.0)).clamp(0.0, 1.0);
            let rgb = [
                lerp_u8(bg[0], bd[0], border_t),
                lerp_u8(bg[1], bd[1], border_t),
                lerp_u8(bg[2], bd[2], border_t),
            ];
            put_premul_argb(&mut buf, w, x, y, rgb, (outer_cov * 246.0).round() as u8);
        }
    }

    if is_dir || count > 1 {
        fill_rect(&mut buf, w, h, [11, 9, 6, 2], ac);
        fill_rect(&mut buf, w, h, [11, 11, 13, 10], ac);
    } else {
        fill_rect(&mut buf, w, h, [12, 8, 10, 14], ac);
        fill_rect(&mut buf, w, h, [14, 11, 6, 1], bg);
        fill_rect(&mut buf, w, h, [14, 14, 6, 1], bg);
        fill_rect(&mut buf, w, h, [14, 17, 4, 1], bg);
    }

    let mut cx = 30usize;
    for ch in text.bytes() {
        if cx + 6 >= w - 8 {
            break;
        }
        draw_glyph_5x7(&mut buf, w, h, cx, 11, ch, fg);
        cx += 7;
    }
    (w, h, buf)
}

/// The dragged name with accents folded, or `1 file` / `1 folder` when the bitmap font cannot draw
/// every character of it.
fn badge_text(name: &str, is_dir: bool, max_chars: usize) -> String {
    let folded = zenfind_core::query::fold_diacritics_ascii(name.as_bytes());
    if folded.iter().any(|&b| glyph_bits_5x7(b).is_none()) {
        return if is_dir { "1 folder" } else { "1 file" }.into();
    }
    // Every byte has a glyph, so the text is ASCII and safe to cut at any byte.
    let mut clean = String::from_utf8_lossy(&folded).into_owned();
    if clean.len() > max_chars {
        clean.truncate(max_chars.saturating_sub(3));
        clean.push_str("...");
    }
    clean
}

fn rounded_rect_sdf(px: f32, py: f32, w: f32, h: f32, r: f32) -> f32 {
    let dx = (px - w * 0.5).abs() - (w * 0.5 - r);
    let dy = (py - h * 0.5).abs() - (h * 0.5 - r);
    (dx.max(0.0).powi(2) + dy.max(0.0).powi(2)).sqrt() + dx.max(dy).min(0.0) - r
}

#[inline]
fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    ((a as f32) * (1.0 - t) + (b as f32) * t).round() as u8
}

#[inline]
fn put_premul_argb(buf: &mut [u8], w: usize, x: usize, y: usize, rgb: [u8; 3], a: u8) {
    let idx = (y * w + x) * 4;
    let af = a as u16;
    buf[idx] = ((rgb[2] as u16 * af + 127) / 255) as u8;
    buf[idx + 1] = ((rgb[1] as u16 * af + 127) / 255) as u8;
    buf[idx + 2] = ((rgb[0] as u16 * af + 127) / 255) as u8;
    buf[idx + 3] = a;
}

fn fill_rect(buf: &mut [u8], w: usize, h: usize, [x0, y0, rw, rh]: [usize; 4], rgb: [u8; 3]) {
    for y in y0..(y0 + rh).min(h) {
        for x in x0..(x0 + rw).min(w) {
            put_premul_argb(buf, w, x, y, rgb, 255);
        }
    }
}

fn draw_glyph_5x7(buf: &mut [u8], w: usize, h: usize, x0: usize, y0: usize, ch: u8, rgb: [u8; 3]) {
    let Some(packed) = glyph_bits_5x7(ch) else {
        return;
    };
    for ry in 0..7 {
        if y0 + ry >= h {
            break;
        }
        let bits = ((packed >> (ry * 5)) & 0x1F) as u8;
        for rx in 0..5 {
            if (bits >> (4 - rx)) & 1 != 0 && x0 + rx < w {
                put_premul_argb(buf, w, x0 + rx, y0 + ry, rgb, 255);
            }
        }
    }
}

/// Compact 35-bit (`7 rows × 5 bits`, row 0 in bits `0..5`) bitmap lookup for ASCII drag badges.
/// `None` for characters the font does not cover.
fn glyph_bits_5x7(ch: u8) -> Option<u64> {
    const LETTERS: [u64; 26] = [
        0x4631FC62E,
        0x7A31F463E,
        0x3A308422E,
        0x72518C65C,
        0x7E10F421F,
        0x4210F421F,
        0x3A31BC22E,
        0x4631FC631,
        0x38842108E,
        0x325210847,
        0x4654C5251,
        0x7E1084210,
        0x4631AD771,
        0x46319D731,
        0x3A318C62E,
        0x4210F463E,
        0x36558C62E,
        0x4654F463E,
        0x78217420F,
        0x10842109F,
        0x3A318C631,
        0x11518C631,
        0x4775AC631,
        0x462A22A31,
        0x108422A31,
        0x7E082083F,
    ];
    const DIGITS: [u64; 10] = [
        0x3A39ACE2E,
        0x388421184,
        0x7E083062E,
        0x78217043E,
        0x085F928C2,
        0x3A210FA1F,
        0x3A318FA0E,
        0x21082083F,
        0x3A317462E,
        0x38217C62E,
    ];
    let bits = match ch.to_ascii_uppercase() {
        c @ b'A'..=b'Z' => LETTERS[(c - b'A') as usize],
        c @ b'0'..=b'9' => DIGITS[(c - b'0') as usize],
        b'.' => 0x318000000,
        b'-' => 0x0000F8000,
        b'_' => 0x7C0000000,
        b'/' => 0x410820841,
        b'(' => 0x088842082,
        b')' => 0x208210888,
        b' ' => 0,
        b'?' => 0x100420A2E,
        _ => return None,
    };
    Some(bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2483_uri_list_and_gnome_encoding_handle_spaces_accents_and_specials() {
        let paths = vec![
            "/home/alex/workspace/release checklist #1 (final).pdf".to_string(),
            "/home/alex/Transferências/relatório_2026.md".to_string(),
            "relative/path/ignored.txt".to_string(),
        ];
        let uris = String::from_utf8(encode_uri_list(&paths)).unwrap();
        assert_eq!(
            uris,
            "file:///home/alex/workspace/release%20checklist%20%231%20%28final%29.pdf\r\n\
             file:///home/alex/Transfer%C3%AAncias/relat%C3%B3rio_2026.md\r\n"
        );

        let gnome = String::from_utf8(encode_gnome_copied_files(&paths)).unwrap();
        assert_eq!(
            gnome,
            "copy\n\
             file:///home/alex/workspace/release%20checklist%20%231%20%28final%29.pdf\n\
             file:///home/alex/Transfer%C3%AAncias/relat%C3%B3rio_2026.md"
        );

        let (w, h, px) = render_drag_pill_argb8888("release_checklist.pdf", 1, false, true);
        assert_eq!(px.len(), w * h * 4);
        assert!(px.as_chunks::<4>().0.iter().any(|p| p[3] > 200));
    }

    #[test]
    fn uris_escape_every_byte_that_has_a_meaning_in_a_url() {
        let paths = ["/w/50% off?.txt", "/w/a&b;c=[1]\n2"].map(String::from);
        assert_eq!(
            String::from_utf8(encode_uri_list(&paths)).unwrap(),
            "file:///w/50%25%20off%3F.txt\r\nfile:///w/a%26b%3Bc%3D%5B1%5D%0A2\r\n"
        );
        // Bytes that are not valid UTF-8 survive as they are on disk.
        let mut out = String::new();
        percent_encode_uri_bytes(b"/w/caf\xE9", &mut out);
        assert_eq!(out, "/w/caf%E9");
    }

    #[test]
    fn an_interrupted_write_carries_on_with_the_rest() {
        struct Flaky(Vec<u8>, usize);
        impl Write for Flaky {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.1 += 1;
                if self.1 % 2 == 0 {
                    return Err(ErrorKind::Interrupted.into());
                }
                self.0.push(buf[0]);
                Ok(1)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (mut out, mut written) = (Flaky(Vec::new(), 0), 0);
        pump_nonblocking_write(&mut out, b"file:///w/a", &mut written);
        assert_eq!(out.0, b"file:///w/a");
    }

    #[test]
    fn drag_badge_never_shows_question_marks_for_names_the_font_cannot_draw() {
        assert_eq!(
            badge_text("relatório_2026.md", false, 24),
            "relatorio_2026.md"
        );
        assert_eq!(badge_text("設計仕様書_2026.md", false, 24), "1 file");
        assert_eq!(badge_text("設計仕様書", true, 24), "1 folder");
        assert_eq!(
            badge_text("release_checklist_final_v2.pdf", false, 24),
            "release_checklist_fin..."
        );
    }

    #[test]
    fn nonblocking_pipe_writer_streams_large_multi_file_uri_list_without_truncation() {
        use calloop::generic::Generic;
        use calloop::{EventLoop, Interest, Mode};
        use std::io::Read as _;

        let paths: Vec<String> = (0..3_000)
            .map(|i| format!("/home/alex/workspace/hyperion/attachments/report_{i:04}_final.pdf"))
            .collect();
        let payload = Arc::<[u8]>::from(encode_uri_list(&paths));
        assert!(payload.len() > 200_000);

        let (mut reader, writer) = std::io::pipe().unwrap();
        set_non_blocking(writer.as_raw_fd()).unwrap();

        let reader_handle = std::thread::spawn(move || {
            let mut out = Vec::new();
            reader.read_to_end(&mut out).unwrap();
            out
        });

        let mut event_loop: EventLoop<()> = EventLoop::try_new().unwrap();
        let mut written = 0usize;
        let expected = Arc::clone(&payload);
        event_loop
            .handle()
            .insert_source(
                Generic::new(writer, Interest::WRITE, Mode::Level),
                move |_, file, _| {
                    Ok(pump_nonblocking_write(
                        unsafe { file.get_mut() },
                        &expected,
                        &mut written,
                    ))
                },
            )
            .unwrap();

        for _ in 0..500 {
            event_loop
                .dispatch(Some(Duration::from_millis(5)), &mut ())
                .unwrap();
            if reader_handle.is_finished() {
                break;
            }
        }
        drop(event_loop);
        let received = reader_handle.join().unwrap();
        assert_eq!(received.as_slice(), &*payload);
    }

    #[test]
    fn x11_clipboard_rejects_oversized_payloads_above_4_mib() {
        let ok_png = ClipboardPayload::ImagePng(Arc::from(vec![0u8; X11_MAX_PROP_BYTES]));
        assert!(validate_x11_clipboard_payload(&ok_png, false).is_ok());

        let too_big_png = ClipboardPayload::ImagePng(Arc::from(vec![0u8; X11_MAX_PROP_BYTES + 1]));
        let err = validate_x11_clipboard_payload(&too_big_png, false).unwrap_err();
        assert!(
            err.contains("4 MiB") && err.contains("drag the file directly"),
            "unexpected clipboard error: {err}"
        );

        let drag_err = validate_x11_clipboard_payload(&too_big_png, true).unwrap_err();
        assert!(
            drag_err.contains("4 MiB")
                && drag_err.contains("Drag selection")
                && !drag_err.contains("drag the file directly"),
            "unexpected drag error: {drag_err}"
        );
    }
}
