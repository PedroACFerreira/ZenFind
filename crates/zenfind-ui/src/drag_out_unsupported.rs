//! Outbound OS file drag-and-drop and file/image clipboard support for Windows
//! (Win32 OLE `IDataObject` + `IDropSource` + `DoDragDrop` with `CF_HDROP`) and macOS
//! (AppKit `NSDraggingItem` + `beginDraggingSessionWithItems:event:source:` and `NSPasteboard`).

use crate::desktop::{record_test_clipboard_files, record_test_clipboard_png, record_test_drag};

#[allow(dead_code)] // Only Wayland and X11 draw a custom badge surface.
pub struct DragRequest {
    pub paths: Vec<String>,
    pub badge_label: String,
    pub is_dir: bool,
    pub dark: bool,
}

#[derive(Default)]
pub struct DragOutManager {
    ctx: eframe::egui::Context,
}

impl DragOutManager {
    pub fn from_creation_context(cc: &eframe::CreationContext<'_>) -> Self {
        Self {
            ctx: cc.egui_ctx.clone(),
        }
    }

    pub fn start_drag(&self, mut req: DragRequest) -> Result<(), String> {
        req.paths
            .retain(|p| !p.is_empty() && std::path::Path::new(p).is_absolute());
        match req.paths.is_empty() {
            true => Err("No valid file paths to drag".into()),
            false if record_test_drag(&req.paths) => Ok(()),
            false => file_clipboard::start_drag(&req.paths),
        }
    }

    pub fn copy_files(&self, mut paths: Vec<String>) -> Result<(), String> {
        paths.retain(|p| !p.is_empty() && std::path::Path::new(p).is_absolute());
        match paths.is_empty() {
            true => Err("No valid file paths to copy".into()),
            false if record_test_clipboard_files(&paths) => Ok(()),
            false => file_clipboard::set(&paths),
        }
    }

    pub fn copy_image_png(&self, png_bytes: Vec<u8>) -> Result<(), String> {
        if png_bytes.is_empty() {
            return Err("Empty image buffer".into());
        }
        if record_test_clipboard_png(png_bytes.len()) {
            return Ok(());
        }
        let img = image::load_from_memory_with_format(&png_bytes, image::ImageFormat::Png)
            .map_err(|e| format!("Cannot read the image: {e}"))?
            .to_rgba8();
        let size = [img.width() as usize, img.height() as usize];
        let ci = eframe::egui::ColorImage::from_rgba_unmultiplied(size, &img);
        self.ctx.copy_image(ci);
        self.ctx.request_repaint();
        Ok(())
    }
}

#[cfg(windows)]
mod file_clipboard {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};
    use std::time::Duration;

    type Ptr = *mut c_void;

    const CF_HDROP: u16 = 15;
    const GMEM_MOVEABLE: u32 = 2;
    const DVASPECT_CONTENT: u32 = 1;
    const TYMED_HGLOBAL: u32 = 1;
    const DATADIR_GET: u32 = 1;
    const DROPEFFECT_COPY: u32 = 1;
    const DROPEFFECT_LINK: u32 = 4;
    const MK_LBUTTON: u32 = 1;
    const S_OK: i32 = 0;
    const S_FALSE: i32 = 1;
    const DATA_S_SAMEFORMATETC: i32 = 0x0004_0130;
    const DRAGDROP_S_DROP: i32 = 0x0004_0100;
    const DRAGDROP_S_CANCEL: i32 = 0x0004_0101;
    const DRAGDROP_S_USEDEFAULTCURSORS: i32 = 0x0004_0102;
    const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
    const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
    const E_POINTER: i32 = 0x8000_4003u32 as i32;
    const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
    const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
    const OLE_E_ADVISENOTSUPPORTED: i32 = 0x8004_0003u32 as i32;
    const DV_E_FORMATETC: i32 = 0x8004_0064u32 as i32;
    const DV_E_LINDEX: i32 = 0x8004_0068u32 as i32;
    const DV_E_TYMED: i32 = 0x8004_0069u32 as i32;
    const DV_E_DVASPECT: i32 = 0x8004_006Bu32 as i32;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Guid(u32, u16, u16, [u8; 8]);
    const COM_TAIL: [u8; 8] = [0xC0, 0, 0, 0, 0, 0, 0, 0x46];
    const IID_IUNKNOWN: Guid = Guid(0, 0, 0, COM_TAIL);
    const IID_IDATAOBJECT: Guid = Guid(0x010E, 0, 0, COM_TAIL);
    const IID_IDROPSOURCE: Guid = Guid(0x0121, 0, 0, COM_TAIL);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Fmt {
        cf_format: u16,
        ptd: Ptr,
        dw_aspect: u32,
        lindex: i32,
        tymed: u32,
    }
    const HDROP_FMT: Fmt = Fmt {
        cf_format: CF_HDROP,
        ptd: ptr::null_mut(),
        dw_aspect: DVASPECT_CONTENT,
        lindex: -1,
        tymed: TYMED_HGLOBAL,
    };

    /// `STGMEDIUM`: `(tymed, hGlobal, pUnkForRelease)`.
    #[repr(C)]
    struct Med(u32, Ptr, Ptr);

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<Fmt>() == 32 && size_of::<Med>() == 24);

    #[link(name = "user32")]
    unsafe extern "system" {
        fn OpenClipboard(owner: Ptr) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(format: u32, data: Ptr) -> Ptr;
        fn CloseClipboard() -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(flags: u32, len: usize) -> Ptr;
        fn GlobalLock(mem: Ptr) -> Ptr;
        fn GlobalUnlock(mem: Ptr) -> i32;
        fn GlobalFree(mem: Ptr) -> Ptr;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn OleInitialize(reserved: Ptr) -> i32;
        fn DoDragDrop(data_obj: Ptr, drop_source: Ptr, ok_effects: u32, effect: *mut u32) -> i32;
    }
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHCreateStdEnumFmtEtc(cfmt: u32, afmt: *const Fmt, ppenum: *mut Ptr) -> i32;
    }

    fn normalize_win_hdrop_path(raw: &str) -> Result<String, String> {
        if raw.is_empty() {
            return Err("File path must not be empty".into());
        }
        if raw.contains('\0') {
            return Err("File path contains an interior NUL byte".into());
        }
        let s = raw.replace('/', "\\");
        if s.len() >= 8 && s[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
            return Ok(format!(r"\\{}", &s[8..]));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return Ok(rest.to_string());
        }
        Ok(s)
    }

    fn dropped_files(paths: &[String]) -> Result<Vec<u8>, String> {
        if paths.is_empty() {
            return Err("No files to place on clipboard".into());
        }
        let mut out: Vec<u8> = [20u32, 0, 0, 0, 1]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        for p in paths {
            let wide = normalize_win_hdrop_path(p)?;
            out.extend(wide.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        }
        out.extend([0, 0]);
        Ok(out)
    }

    unsafe fn alloc_hglobal(data: &[u8]) -> Ptr {
        unsafe {
            let mem = GlobalAlloc(GMEM_MOVEABLE, data.len());
            let dst = if mem.is_null() {
                ptr::null_mut()
            } else {
                GlobalLock(mem)
            };
            if dst.is_null() {
                if !mem.is_null() {
                    GlobalFree(mem);
                }
                return ptr::null_mut();
            }
            ptr::copy_nonoverlapping(data.as_ptr(), dst.cast(), data.len());
            GlobalUnlock(mem);
            mem
        }
    }

    pub fn set(paths: &[String]) -> Result<(), String> {
        let fmt_err = |op, err: std::io::Error| Err(format!("Cannot {op} the clipboard: {err}"));
        let data = dropped_files(paths)?;
        let mut open_err = None;
        let opened = (0..3).any(|i| {
            if unsafe { OpenClipboard(ptr::null_mut()) != 0 } {
                true
            } else {
                open_err = Some(std::io::Error::last_os_error());
                if i < 2 {
                    std::thread::sleep(Duration::from_millis(1));
                }
                false
            }
        });
        if !opened {
            return fmt_err(
                "open",
                open_err.unwrap_or_else(std::io::Error::last_os_error),
            );
        }
        unsafe {
            let mem = alloc_hglobal(&data);
            let mut fill_err = None;
            let ok = if mem.is_null() {
                fill_err = Some(std::io::Error::last_os_error());
                false
            } else if EmptyClipboard() == 0 || SetClipboardData(u32::from(CF_HDROP), mem).is_null()
            {
                fill_err = Some(std::io::Error::last_os_error());
                GlobalFree(mem);
                false
            } else {
                true
            };
            CloseClipboard();
            match fill_err {
                None if ok => Ok(()),
                Some(err) => fmt_err("fill", err),
                None => fmt_err("fill", std::io::Error::last_os_error()),
            }
        }
    }

    unsafe fn com_qi(
        this: Ptr,
        refs: &AtomicU32,
        iid: Guid,
        riid: *const Guid,
        ppv: *mut Ptr,
    ) -> i32 {
        if ppv.is_null() {
            return E_POINTER;
        }
        unsafe { *ppv = ptr::null_mut() };
        match unsafe { riid.as_ref() } {
            None => E_INVALIDARG,
            Some(&id) if id == IID_IUNKNOWN || id == iid => {
                refs.fetch_add(1, Ordering::Relaxed);
                unsafe { *ppv = this };
                S_OK
            }
            Some(_) => E_NOINTERFACE,
        }
    }

    unsafe fn com_release<T>(this: *mut T, refs: &AtomicU32) -> u32 {
        match refs.fetch_sub(1, Ordering::Release) {
            1 => {
                fence(Ordering::Acquire);
                unsafe { drop(Box::from_raw(this)) };
                0
            }
            prev => prev - 1,
        }
    }

    #[repr(C)]
    struct DataVtbl {
        qi: unsafe extern "system" fn(*mut DataObj, *const Guid, *mut Ptr) -> i32,
        add_ref: unsafe extern "system" fn(*mut DataObj) -> u32,
        release: unsafe extern "system" fn(*mut DataObj) -> u32,
        get_data: unsafe extern "system" fn(*mut DataObj, *const Fmt, *mut Med) -> i32,
        get_data_here: unsafe extern "system" fn(*mut DataObj, *const Fmt, *mut Med) -> i32,
        query_get_data: unsafe extern "system" fn(*mut DataObj, *const Fmt) -> i32,
        get_canonical: unsafe extern "system" fn(*mut DataObj, *const Fmt, *mut Fmt) -> i32,
        set_data: unsafe extern "system" fn(*mut DataObj, *const Fmt, *const Med, i32) -> i32,
        enum_fmt: unsafe extern "system" fn(*mut DataObj, u32, *mut Ptr) -> i32,
        d_advise: unsafe extern "system" fn(*mut DataObj, *const Fmt, u32, Ptr, *mut u32) -> i32,
        d_unadvise: unsafe extern "system" fn(*mut DataObj, u32) -> i32,
        enum_advise: unsafe extern "system" fn(*mut DataObj, *mut Ptr) -> i32,
    }

    #[repr(C)]
    struct DataObj {
        #[allow(dead_code)]
        vtbl: *const DataVtbl,
        refs: AtomicU32,
        hdrop: Vec<u8>,
    }

    unsafe fn check_hdrop(fmt: *const Fmt) -> i32 {
        match unsafe { fmt.as_ref() } {
            None => E_INVALIDARG,
            Some(f) if f.cf_format != CF_HDROP => DV_E_FORMATETC,
            Some(f) if (f.dw_aspect & DVASPECT_CONTENT) == 0 => DV_E_DVASPECT,
            Some(f) if f.lindex != -1 => DV_E_LINDEX,
            Some(f) if (f.tymed & TYMED_HGLOBAL) == 0 => DV_E_TYMED,
            Some(_) => S_OK,
        }
    }

    unsafe extern "system" fn d_qi(t: *mut DataObj, r: *const Guid, p: *mut Ptr) -> i32 {
        unsafe { com_qi(t.cast(), &(*t).refs, IID_IDATAOBJECT, r, p) }
    }
    unsafe extern "system" fn d_add(t: *mut DataObj) -> u32 {
        unsafe { (*t).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }
    unsafe extern "system" fn d_rel(t: *mut DataObj) -> u32 {
        unsafe { com_release(t, &(*t).refs) }
    }
    unsafe extern "system" fn d_get(t: *mut DataObj, fmt: *const Fmt, med: *mut Med) -> i32 {
        if med.is_null() {
            return E_POINTER;
        }
        unsafe {
            *med = Med(0, ptr::null_mut(), ptr::null_mut());
            let hr = check_hdrop(fmt);
            if hr != S_OK {
                return hr;
            }
            let mem = alloc_hglobal(&(*t).hdrop);
            if mem.is_null() {
                return E_OUTOFMEMORY;
            }
            *med = Med(TYMED_HGLOBAL, mem, ptr::null_mut());
            S_OK
        }
    }
    unsafe extern "system" fn d_here(_: *mut DataObj, _: *const Fmt, _: *mut Med) -> i32 {
        E_NOTIMPL
    }
    unsafe extern "system" fn d_qget(_: *mut DataObj, fmt: *const Fmt) -> i32 {
        unsafe { check_hdrop(fmt) }
    }
    unsafe extern "system" fn d_canon(_: *mut DataObj, fin: *const Fmt, fout: *mut Fmt) -> i32 {
        match (fout.is_null(), unsafe { fin.as_ref() }) {
            (true, _) => E_POINTER,
            (false, None) => E_INVALIDARG,
            (false, Some(&f)) => {
                unsafe {
                    *fout = Fmt {
                        ptd: ptr::null_mut(),
                        ..f
                    }
                };
                DATA_S_SAMEFORMATETC
            }
        }
    }
    unsafe extern "system" fn d_set(_: *mut DataObj, _: *const Fmt, _: *const Med, _: i32) -> i32 {
        E_NOTIMPL
    }
    unsafe extern "system" fn d_enum(_: *mut DataObj, dir: u32, ppenum: *mut Ptr) -> i32 {
        if ppenum.is_null() {
            return E_POINTER;
        }
        unsafe { *ppenum = ptr::null_mut() };
        match dir {
            DATADIR_GET => unsafe { SHCreateStdEnumFmtEtc(1, &HDROP_FMT, ppenum) },
            _ => E_NOTIMPL,
        }
    }
    unsafe extern "system" fn d_adv(
        _: *mut DataObj,
        _: *const Fmt,
        _: u32,
        _: Ptr,
        c: *mut u32,
    ) -> i32 {
        if !c.is_null() {
            unsafe { *c = 0 };
        }
        OLE_E_ADVISENOTSUPPORTED
    }
    unsafe extern "system" fn d_unadv(_: *mut DataObj, _: u32) -> i32 {
        OLE_E_ADVISENOTSUPPORTED
    }
    unsafe extern "system" fn d_eadv(_: *mut DataObj, ppenum: *mut Ptr) -> i32 {
        if !ppenum.is_null() {
            unsafe { *ppenum = ptr::null_mut() };
        }
        OLE_E_ADVISENOTSUPPORTED
    }

    static DATA_VTBL: DataVtbl = DataVtbl {
        qi: d_qi,
        add_ref: d_add,
        release: d_rel,
        get_data: d_get,
        get_data_here: d_here,
        query_get_data: d_qget,
        get_canonical: d_canon,
        set_data: d_set,
        enum_fmt: d_enum,
        d_advise: d_adv,
        d_unadvise: d_unadv,
        enum_advise: d_eadv,
    };

    #[repr(C)]
    struct DropVtbl {
        qi: unsafe extern "system" fn(*mut DropSrc, *const Guid, *mut Ptr) -> i32,
        add_ref: unsafe extern "system" fn(*mut DropSrc) -> u32,
        release: unsafe extern "system" fn(*mut DropSrc) -> u32,
        query_continue: unsafe extern "system" fn(*mut DropSrc, i32, u32) -> i32,
        give_feedback: unsafe extern "system" fn(*mut DropSrc, u32) -> i32,
    }

    #[repr(C)]
    struct DropSrc {
        #[allow(dead_code)]
        vtbl: *const DropVtbl,
        refs: AtomicU32,
        saw_down: AtomicBool,
    }

    unsafe extern "system" fn s_qi(t: *mut DropSrc, r: *const Guid, p: *mut Ptr) -> i32 {
        unsafe { com_qi(t.cast(), &(*t).refs, IID_IDROPSOURCE, r, p) }
    }
    unsafe extern "system" fn s_add(t: *mut DropSrc) -> u32 {
        unsafe { (*t).refs.fetch_add(1, Ordering::Relaxed) + 1 }
    }
    unsafe extern "system" fn s_rel(t: *mut DropSrc) -> u32 {
        unsafe { com_release(t, &(*t).refs) }
    }
    unsafe extern "system" fn s_cont(t: *mut DropSrc, esc: i32, keys: u32) -> i32 {
        match (esc != 0, (keys & MK_LBUTTON) != 0) {
            (true, _) => DRAGDROP_S_CANCEL,
            (false, true) => {
                unsafe { (*t).saw_down.store(true, Ordering::Relaxed) };
                S_OK
            }
            (false, false) if unsafe { (*t).saw_down.load(Ordering::Relaxed) } => DRAGDROP_S_DROP,
            (false, false) => DRAGDROP_S_CANCEL,
        }
    }
    unsafe extern "system" fn s_fb(_: *mut DropSrc, _: u32) -> i32 {
        DRAGDROP_S_USEDEFAULTCURSORS
    }

    static DROP_VTBL: DropVtbl = DropVtbl {
        qi: s_qi,
        add_ref: s_add,
        release: s_rel,
        query_continue: s_cont,
        give_feedback: s_fb,
    };

    fn ensure_ole_init() -> Result<(), String> {
        thread_local! {
            static OLE_READY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        }
        OLE_READY.with(|ready| {
            if ready.get() {
                return Ok(());
            }
            match unsafe { OleInitialize(ptr::null_mut()) } {
                S_OK | S_FALSE => {
                    ready.set(true);
                    Ok(())
                }
                RPC_E_CHANGED_MODE => {
                    // Thread already initialized COM in MTA mode; do not latch permanent failure.
                    Ok(())
                }
                hr => Err(format!(
                    "Cannot initialize OLE drag-and-drop (0x{:08x})",
                    hr as u32
                )),
            }
        })
    }

    pub fn start_drag(paths: &[String]) -> Result<(), String> {
        let hdrop = dropped_files(paths)?;
        ensure_ole_init()?;
        let data = Box::into_raw(Box::new(DataObj {
            vtbl: &DATA_VTBL,
            refs: AtomicU32::new(1),
            hdrop,
        }));
        let src = Box::into_raw(Box::new(DropSrc {
            vtbl: &DROP_VTBL,
            refs: AtomicU32::new(1),
            saw_down: AtomicBool::new(false),
        }));
        let mut effect = 0u32;
        let hr = unsafe {
            let r = DoDragDrop(
                data.cast(),
                src.cast(),
                DROPEFFECT_COPY | DROPEFFECT_LINK,
                &mut effect,
            );
            d_rel(data);
            s_rel(src);
            r
        };
        match hr >= 0 {
            true => Ok(()),
            false => Err(format!("Drag-and-drop failed (0x{:08x})", hr as u32)),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[link(name = "ole32")]
        unsafe extern "system" {
            fn ReleaseStgMedium(med: *mut Med);
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GlobalSize(mem: Ptr) -> usize;
        }

        #[repr(C)]
        struct EnumVtbl {
            qi: unsafe extern "system" fn(Ptr, *const Guid, *mut Ptr) -> i32,
            add_ref: unsafe extern "system" fn(Ptr) -> u32,
            release: unsafe extern "system" fn(Ptr) -> u32,
            next: unsafe extern "system" fn(Ptr, u32, *mut Fmt, *mut u32) -> i32,
        }

        #[test]
        fn dropped_files_layout_and_com_drag_roundtrip() {
            assert!(dropped_files(&[]).is_err());
            assert!(dropped_files(&["C:\\bad\0path.txt".into()]).is_err());

            let got =
                dropped_files(&[r"\\?\C:/a/é.txt".into(), r"\\?\UNC\srv\share\b".into()]).unwrap();
            assert_eq!(&got[..4], &20u32.to_le_bytes());
            assert!(got[4..16].iter().all(|&b| b == 0));
            assert_eq!(&got[16..20], &1u32.to_le_bytes());
            let u16s: Vec<u16> = got[20..]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            assert_eq!(
                String::from_utf16(&u16s).unwrap(),
                "C:\\a\\é.txt\0\\\\srv\\share\\b\0\0"
            );

            ensure_ole_init().unwrap();
            let paths = vec!["C:/Users/Ann/report.pdf".into(), "D:/data/é.csv".into()];
            let expected = dropped_files(&paths).unwrap();
            let hdrop = expected.clone();
            let obj = Box::into_raw(Box::new(DataObj {
                vtbl: &DATA_VTBL,
                refs: AtomicU32::new(1),
                hdrop,
            }));
            let fmt = |cf, ty, li| Fmt {
                cf_format: cf,
                tymed: ty,
                lindex: li,
                ..HDROP_FMT
            };

            unsafe {
                let mut q: Ptr = ptr::null_mut();
                assert_eq!(
                    (d_qi(obj, &IID_IDROPSOURCE, &mut q), q.is_null()),
                    (E_NOINTERFACE, true)
                );
                assert_eq!(
                    (d_qi(obj, &IID_IDATAOBJECT, &mut q), q, d_rel(obj)),
                    (S_OK, obj.cast(), 1)
                );
                assert_eq!(d_qget(obj, &HDROP_FMT), S_OK);
                assert_eq!(d_qget(obj, &fmt(1, TYMED_HGLOBAL, -1)), DV_E_FORMATETC);
                assert_eq!(d_qget(obj, &fmt(CF_HDROP, 4, -1)), DV_E_TYMED);
                assert_eq!(d_qget(obj, &fmt(CF_HDROP, TYMED_HGLOBAL, 0)), DV_E_LINDEX);

                let mut med = Med(0, ptr::null_mut(), ptr::null_mut());
                assert_eq!(d_get(obj, &HDROP_FMT, &mut med), S_OK);
                assert!(med.0 == TYMED_HGLOBAL && GlobalSize(med.1) >= expected.len());
                let raw =
                    std::slice::from_raw_parts(GlobalLock(med.1).cast::<u8>(), expected.len());
                assert_eq!(raw, expected.as_slice());
                GlobalUnlock(med.1);
                ReleaseStgMedium(&mut med);

                let (mut ep, mut out_f, mut n) = (ptr::null_mut(), fmt(0, TYMED_HGLOBAL, -1), 0u32);
                assert_eq!(d_enum(obj, DATADIR_GET, &mut ep), S_OK);
                let vtbl = *(ep as *const *const EnumVtbl);
                assert_eq!(((*vtbl).next)(ep, 1, &mut out_f, &mut n), S_OK);
                assert_eq!((n, out_f.cf_format), (1, CF_HDROP));
                ((*vtbl).release)(ep);
                assert_eq!(d_rel(obj), 0);

                let src = Box::into_raw(Box::new(DropSrc {
                    vtbl: &DROP_VTBL,
                    refs: AtomicU32::new(1),
                    saw_down: AtomicBool::new(false),
                }));
                assert_eq!(
                    (s_cont(src, 0, 0), s_cont(src, 0, MK_LBUTTON)),
                    (DRAGDROP_S_CANCEL, S_OK)
                );
                assert_eq!(
                    (s_cont(src, 0, 0), s_cont(src, 1, MK_LBUTTON)),
                    (DRAGDROP_S_DROP, DRAGDROP_S_CANCEL)
                );
                assert_eq!(
                    (s_fb(src, DROPEFFECT_COPY), s_rel(src)),
                    (DRAGDROP_S_USEDEFAULTCURSORS, 0)
                );
            }
            // Headless Windows CI runners have no interactive desktop input queue to exit modal `DoDragDrop`.
            if std::env::var_os("CI").is_none() {
                let res = start_drag(&paths);
                assert!(
                    res.is_ok()
                        || res.as_ref().err().map(String::as_str)
                            == Some("Drag-and-drop failed (0x80004005)"),
                    "{res:?}"
                );
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod file_clipboard {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::mem::transmute;
    use std::ptr;
    use std::sync::OnceLock;

    type Id = *mut c_void;
    type Sel = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NSPoint(f64, f64);
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NSSize(f64, f64);
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NSRect(NSPoint, NSSize);

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn objc_allocateClassPair(superclass: Id, name: *const c_char, extra: usize) -> Id;
        fn objc_registerClassPair(cls: Id);
        fn class_addMethod(
            cls: Id,
            name: Sel,
            imp: unsafe extern "C" fn(),
            ty: *const c_char,
        ) -> c_char;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    macro_rules! msg {
        ($obj:expr, $sel:literal $(, $arg:expr => $ty:ty)* ; $ret:ty) => {{
            let f: unsafe extern "C" fn(Id, Sel $(, $ty)*) -> $ret = transmute(objc_msgSend as *const ());
            f($obj, sel_registerName($sel.as_ptr()) $(, $arg)*)
        }};
        ($obj:expr, $sel:literal $(, $arg:expr => $ty:ty)*) => {
            msg!($obj, $sel $(, $arg => $ty)* ; Id)
        };
    }

    unsafe fn cls(name: &CStr) -> Id {
        unsafe { objc_getClass(name.as_ptr()) }
    }
    fn req(p: Id, err: &str) -> Result<Id, String> {
        (!p.is_null()).then_some(p).ok_or_else(|| err.into())
    }
    fn alt(a: Id, b: Id) -> Id {
        if a.is_null() { b } else { a }
    }

    unsafe extern "C" fn drag_op_mask(_: Id, _: Sel, _: Id, _: isize) -> usize {
        1 // NSDragOperationCopy
    }

    unsafe fn drag_source() -> Id {
        static SOURCE: OnceLock<usize> = OnceLock::new();
        *SOURCE.get_or_init(|| unsafe {
            let mut c = cls(c"ZenFindDragSource");
            if c.is_null() {
                let obj = cls(c"NSObject");
                if !obj.is_null() {
                    c = objc_allocateClassPair(obj, c"ZenFindDragSource".as_ptr(), 0);
                    if !c.is_null() {
                        let sel = sel_registerName(
                            c"draggingSession:sourceOperationMaskForDraggingContext:".as_ptr(),
                        );
                        let fn_ptr =
                            drag_op_mask as unsafe extern "C" fn(Id, Sel, Id, isize) -> usize;
                        let _ = class_addMethod(c, sel, transmute(fn_ptr), c"Q@:@q".as_ptr());
                        objc_registerClassPair(c);
                    }
                }
            }
            if c.is_null() {
                0
            } else {
                msg!(msg!(c, c"alloc"), c"init") as usize
            }
        }) as Id
    }

    fn to_cstrings(paths: &[String]) -> Result<Vec<CString>, String> {
        paths
            .iter()
            .map(|p| CString::new(p.as_str()).map_err(|_| format!("Not a valid path: {p:?}")))
            .collect()
    }

    unsafe fn ns_path_and_url(path: &CString) -> Option<(Id, Id)> {
        unsafe {
            let ns = msg!(cls(c"NSString"), c"stringWithUTF8String:", path.as_ptr().cast() => *const c_void);
            let url = if ns.is_null() {
                ptr::null_mut()
            } else {
                msg!(cls(c"NSURL"), c"fileURLWithPath:", ns => Id)
            };
            (!url.is_null()).then_some((ns, url))
        }
    }

    pub fn start_drag(paths: &[String]) -> Result<(), String> {
        let cpaths = to_cstrings(paths)?;
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let res = (|| {
                let app = req(
                    msg!(cls(c"NSApplication"), c"sharedApplication"),
                    "NSApplication unavailable",
                )?;
                let win = req(
                    alt(msg!(app, c"keyWindow"), msg!(app, c"mainWindow")),
                    "No active macOS window",
                )?;
                let view = req(
                    msg!(win, c"contentView"),
                    "Active macOS window has no contentView",
                )?;
                let ev = req(
                    msg!(win, c"currentEvent"),
                    "Hold left mouse button on an item and drag to move it out",
                )?;
                let ev_type = msg!(ev, c"type" ; usize);
                // NSEventType: LeftMouseDown = 1, LeftMouseUp = 2, LeftMouseDragged = 6.
                if !matches!(ev_type, 1 | 2 | 6) {
                    return Err("Drag requires an active left-mouse event on the window".into());
                }
                let src = req(drag_source(), "Cannot create AppKit drag source")?;

                let win_pt = msg!(ev, c"locationInWindow" ; NSPoint);
                let pt = msg!(view, c"convertPoint:fromView:", win_pt => NSPoint, ptr::null_mut() => Id ; NSPoint);
                let items = msg!(cls(c"NSMutableArray"), c"array");
                let ws = msg!(cls(c"NSWorkspace"), c"sharedWorkspace");

                for (i, p) in cpaths.iter().enumerate() {
                    let Some((ns, url)) = ns_path_and_url(p) else {
                        continue;
                    };
                    let raw = msg!(cls(c"NSDraggingItem"), c"alloc");
                    let init = if raw.is_null() {
                        ptr::null_mut()
                    } else {
                        msg!(raw, c"initWithPasteboardWriter:", url => Id)
                    };
                    if init.is_null() {
                        continue;
                    }
                    let item = msg!(init, c"autorelease");
                    let off = (i.min(5) as f64) * 4.0;
                    let frame = NSRect(
                        NSPoint(pt.0 - 16.0 + off, pt.1 - 16.0 - off),
                        NSSize(32.0, 32.0),
                    );
                    let icon = if ws.is_null() {
                        ptr::null_mut()
                    } else {
                        msg!(ws, c"iconForFile:", ns => Id)
                    };
                    match icon.is_null() {
                        false => {
                            msg!(item, c"setDraggingFrame:contents:", frame => NSRect, icon => Id ; ())
                        }
                        true => msg!(item, c"setDraggingFrame:", frame => NSRect ; ()),
                    }
                    msg!(items, c"addObject:", item => Id);
                }
                if msg!(items, c"count" ; usize) == 0 {
                    return Err("No valid file URLs to drag".into());
                }
                let sess = msg!(view, c"beginDraggingSessionWithItems:event:source:", items => Id, ev => Id, src => Id);
                req(sess, "macOS did not start the dragging session").map(|_| ())
            })();
            objc_autoreleasePoolPop(pool);
            res
        }
    }

    pub fn set(paths: &[String]) -> Result<(), String> {
        let cpaths = to_cstrings(paths)?;
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let urls = msg!(cls(c"NSMutableArray"), c"array");
            for (_, url) in cpaths.iter().filter_map(|p| ns_path_and_url(p)) {
                msg!(urls, c"addObject:", url => Id);
            }
            let board = msg!(cls(c"NSPasteboard"), c"generalPasteboard");
            msg!(board, c"clearContents");
            let ok = msg!(board, c"writeObjects:", urls => Id ; c_char) != 0;
            objc_autoreleasePoolPop(pool);
            if ok {
                Ok(())
            } else {
                Err("The clipboard did not take the files".into())
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod file_clipboard {
    pub fn start_drag(_paths: &[String]) -> Result<(), String> {
        Err("Dragging files out is not available on this system".into())
    }
    pub fn set(_paths: &[String]) -> Result<(), String> {
        Err("Copying files to the clipboard is not available on this system".into())
    }
}
