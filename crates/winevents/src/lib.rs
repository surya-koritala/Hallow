//! Live pull-model reader for the local Windows Event Log (`wevtapi.dll`).
//!
//! On non-Windows targets this crate is intentionally empty.
#![cfg(windows)]

pub mod files;
pub mod service;

use std::collections::HashMap;
use std::io;
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_EVT_INVALID_EVENT_DATA, ERROR_EVT_QUERY_RESULT_STALE,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND,
    GetLastError, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtCreateBookmark, EvtFormatMessage, EvtFormatMessageEvent, EvtNext,
    EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderBookmark, EvtRenderEventXml, EvtSubscribe, EvtSubscribeStartAfterBookmark,
    EvtSubscribeStartAtOldestRecord, EvtSubscribeStrict, EvtUpdateBookmark,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};

const MAX_BATCH: usize = 31;
const MAX_PUBLISHERS: usize = 512;
const INITIAL_UTF16_LEN: usize = 4096;
const MAX_RETAINED_UTF16: usize = 64 * 1024;
const MAX_EVENT_UTF16: usize = 4 * 1024 * 1024;
/// `EvtNext` says at once if there is nothing, so it only waits this long if Windows is slow.
const NEXT_TIMEOUT_MS: u32 = 1000;
const ERROR_TIMEOUT: u32 = 1460;
const RPC_S_INVALID_BOUND: u32 = 1734;
const ERROR_INVALID_OPERATION: u32 = 4317;

trait FlagU32 {
    fn flag(self) -> u32;
}

impl FlagU32 for u32 {
    fn flag(self) -> u32 {
        self
    }
}

impl FlagU32 for i32 {
    fn flag(self) -> u32 {
        u32::try_from(self).unwrap_or(0)
    }
}

/// Whether a bookmark can be the reason of this error: its event is gone, or it was damaged.
const fn is_bad_bookmark(code: u32) -> bool {
    matches!(
        code,
        ERROR_NOT_FOUND
            | ERROR_EVT_QUERY_RESULT_STALE
            | ERROR_EVT_INVALID_EVENT_DATA
            | ERROR_INVALID_PARAMETER
    )
}

fn win_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code.cast_signed())
}

fn to_wide_nul(text: &str) -> io::Result<Vec<u16>> {
    if text.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains an interior NUL byte",
        ));
    }
    let mut out: Vec<u16> = text.encode_utf16().collect();
    out.push(0);
    Ok(out)
}

fn duration_to_win_ms(dur: Duration) -> u32 {
    if dur.is_zero() {
        return 0;
    }
    let ms = dur.as_millis().max(1);
    u32::try_from(ms).unwrap_or(u32::MAX - 1).min(u32::MAX - 1)
}

fn decode_utf16_trimmed(units: &[u16]) -> String {
    let mut slice = units;
    while let Some((&0, rest)) = slice.split_last() {
        slice = rest;
    }
    String::from_utf16_lossy(slice)
}

#[derive(Debug)]
struct WinHandle(HANDLE);

impl WinHandle {
    fn new_manual_reset() -> io::Result<Self> {
        // SAFETY: Null security attributes and null name create an unnamed manual-reset,
        // initially unsignaled event handle.
        let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    const fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for WinHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `CreateEventW`, is owned exclusively by this
        // `WinHandle`, and is closed once here.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

// SAFETY: Win32 event handles are thread-safe kernel objects that may be waited on, signaled,
// reset, or closed from any thread.
unsafe impl Send for WinHandle {}
// SAFETY: Concurrent `SetEvent`, `ResetEvent`, and wait calls on a Win32 event handle are safe.
unsafe impl Sync for WinHandle {}

#[derive(Debug)]
struct EvtHandle(EVT_HANDLE);

impl EvtHandle {
    const fn raw(&self) -> EVT_HANDLE {
        self.0
    }

    fn create_bookmark(xml: Option<&[u16]>) -> io::Result<Self> {
        let xml_ptr = match xml {
            Some(w) => w.as_ptr(),
            None => ptr::null(),
        };
        // SAFETY: `xml_ptr` is either null or points to a NUL-terminated UTF-16 slice alive
        // for the duration of this call.
        let handle = unsafe { EvtCreateBookmark(xml_ptr) };
        if handle == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    /// All events after `bookmark`, or from the oldest one on, and then the new ones.
    fn subscribe(
        signal: &WinHandle,
        channel: &[u16],
        query: &[u16],
        bookmark: Option<&Self>,
    ) -> Result<Self, u32> {
        let flags = if bookmark.is_some() {
            (EvtSubscribeStartAfterBookmark | EvtSubscribeStrict).flag()
        } else {
            EvtSubscribeStartAtOldestRecord.flag()
        };
        let bookmark = bookmark.map_or(0, Self::raw);
        // SAFETY: `signal` is a valid event handle, `channel` and `query` are NUL-terminated
        // UTF-16 slices, `bookmark` is 0 or a valid bookmark handle, and `callback` is `None`.
        let handle = unsafe {
            EvtSubscribe(
                0,
                signal.raw(),
                channel.as_ptr(),
                query.as_ptr(),
                bookmark,
                ptr::null(),
                None,
                flags,
            )
        };
        if handle == 0 {
            // SAFETY: `GetLastError` reads the thread-local error code set by `EvtSubscribe`.
            return Err(unsafe { GetLastError() });
        }
        Ok(Self(handle))
    }

    /// A bookmark at the newest event, and whether there is one. A subscription after it gets all
    /// events from now on, also when it has to be opened again before the first one was read.
    fn newest(channel: &[u16], query: &[u16]) -> io::Result<(Self, bool)> {
        let bookmark = Self::create_bookmark(None)?;
        let flags = (EvtQueryChannelPath | EvtQueryReverseDirection).flag();
        // SAFETY: `channel` and `query` are NUL-terminated UTF-16 slices alive for this call.
        let events = unsafe { EvtQuery(0, channel.as_ptr(), query.as_ptr(), flags) };
        if events == 0 {
            return Err(io::Error::last_os_error());
        }
        let events = Self(events);
        let (mut event, mut found) = (0, 0);
        // SAFETY: `events` is a valid query, with room for one event handle and its count.
        let ok = unsafe {
            EvtNext(
                events.raw(),
                1,
                &raw mut event,
                NEXT_TIMEOUT_MS,
                0,
                &raw mut found,
            )
        };
        if ok == 0 || found == 0 {
            let err = io::Error::last_os_error();
            let is_empty = err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS.cast_signed());
            return if is_empty {
                Ok((bookmark, false))
            } else {
                Err(err)
            };
        }
        let event = Self(event);
        // SAFETY: both are valid handles.
        if unsafe { EvtUpdateBookmark(bookmark.raw(), event.raw()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((bookmark, true))
    }

    fn open_publisher_metadata(publisher: &[u16]) -> Option<Self> {
        // SAFETY: `publisher` is a NUL-terminated UTF-16 slice; zero session and null log
        // path open local provider metadata for the calling thread locale.
        let handle = unsafe { EvtOpenPublisherMetadata(0, publisher.as_ptr(), ptr::null(), 0, 0) };
        (handle != 0).then_some(Self(handle))
    }
}

impl Drop for EvtHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-zero `EVT_HANDLE` owned exclusively by this `EvtHandle`
        // and closed once here.
        unsafe {
            let _ = EvtClose(self.0);
        }
    }
}

// SAFETY: `EvtHandle` owns its `EVT_HANDLE` exclusively, is not `Sync`, and `wevtapi` handles
// may be moved to and closed from another thread without concurrent access.
unsafe impl Send for EvtHandle {}

struct EventHandles {
    handles: [EVT_HANDLE; MAX_BATCH],
    len: usize,
}

impl EventHandles {
    fn as_slice(&self) -> &[EVT_HANDLE] {
        &self.handles[..self.len]
    }
}

impl Drop for EventHandles {
    fn drop(&mut self) {
        for &h in &self.handles[..self.len] {
            if h != 0 {
                // SAFETY: Every non-zero handle in `handles[..len]` was returned by `EvtNext`,
                // is owned by this guard, and is closed once here.
                unsafe {
                    let _ = EvtClose(h);
                }
            }
        }
    }
}

/// Manual-reset event used to wake and stop one or more [`Subscription`] loops.
#[derive(Debug, Clone)]
pub struct StopEvent {
    handle: Arc<WinHandle>,
}

impl StopEvent {
    /// Create a new unsignaled stop event.
    ///
    /// # Errors
    /// Returns the OS error if `CreateEventW` fails.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            handle: Arc::new(WinHandle::new_manual_reset()?),
        })
    }

    /// Wake every waiter on this stop event.
    pub fn signal(&self) {
        // SAFETY: `self.handle` is a valid manual-reset event handle owned by the `Arc`.
        unsafe {
            let _ = SetEvent(self.handle.raw());
        }
    }

    /// Wait up to `timeout` for the stop event to be signaled. Returns `true` if signaled.
    pub fn wait(&self, timeout: Duration) -> bool {
        let ms = duration_to_win_ms(timeout);
        // SAFETY: `self.handle` is a valid event handle owned by the `Arc`.
        let res = unsafe { WaitForSingleObject(self.handle.raw(), ms) };
        res == WAIT_OBJECT_0
    }

    fn is_signaled(&self) -> bool {
        self.wait(Duration::ZERO)
    }

    fn raw(&self) -> HANDLE {
        self.handle.raw()
    }
}

/// Where a [`Subscription`] starts reading in a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start<'a> {
    /// Only events written after the subscription is opened.
    Future,
    /// Existing events starting at the oldest record, followed by new events.
    Oldest,
    /// Events strictly after the saved bookmark XML, followed by new events.
    AfterBookmark(&'a str),
}

/// One event read from a Windows Event Log channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub xml: String,
    pub message: Option<String>,
}

enum PullOutcome {
    Events,
    NoMore,
    /// Windows was too slow. The events are still there.
    Late,
    Resubscribed,
}

#[derive(Debug, Default)]
struct PublisherCache {
    entries: HashMap<String, Option<EvtHandle>>,
}

impl PublisherCache {
    fn format_event(
        &mut self,
        provider: &str,
        event: EVT_HANDLE,
        buf: &mut Vec<u16>,
    ) -> Option<String> {
        if let Some(entry) = self.entries.get(provider) {
            return entry
                .as_ref()
                .and_then(|meta| format_message(meta.raw(), event, buf));
        }
        let wide = to_wide_nul(provider).ok()?;
        let opened = EvtHandle::open_publisher_metadata(&wide);
        let formatted = opened
            .as_ref()
            .and_then(|meta| format_message(meta.raw(), event, buf));
        if self.entries.len() < MAX_PUBLISHERS {
            self.entries.insert(provider.to_owned(), opened);
        }
        formatted
    }
}

/// Pull-model subscription to one local Windows Event Log channel.
#[derive(Debug)]
pub struct Subscription {
    channel_w: Vec<u16>,
    query_w: Vec<u16>,
    // (closed in this order: Windows still uses the signal until the subscription is closed)
    sub: EvtHandle,
    signal: WinHandle,
    bookmark: EvtHandle,
    has_bookmark: bool,
    draining: bool,
    batch_size: usize,
    include_message: bool,
    bookmark_reset: Option<u32>,
    unreadable: Option<(usize, io::Error)>,
    xml_buf: Vec<u16>,
    msg_buf: Vec<u16>,
    publishers: PublisherCache,
}

impl Subscription {
    /// Subscribe to `channel` with an `XPath` `query` (`"*"` if empty) starting at `start`.
    ///
    /// When `start` is [`Start::AfterBookmark`] and Windows returns `ERROR_NOT_FOUND` (1168) or
    /// `ERROR_EVT_QUERY_RESULT_STALE` (15011), this falls back to the oldest record and records
    /// the error code for [`Subscription::take_bookmark_reset`].
    ///
    /// # Errors
    /// Returns the OS error if creating the signal event, bookmark, or subscription fails.
    pub fn open(channel: &str, query: &str, start: Start<'_>) -> io::Result<Self> {
        let channel_w = to_wide_nul(channel)?;
        let query_text = if query.trim().is_empty() { "*" } else { query };
        let query_w = to_wide_nul(query_text)?;
        let signal = WinHandle::new_manual_reset()?;
        let mut bookmark_reset = None;
        let (mut bookmark, mut has_bookmark) = match start {
            Start::Oldest => (EvtHandle::create_bookmark(None)?, false),
            Start::Future => EvtHandle::newest(&channel_w, &query_w)?,
            Start::AfterBookmark(xml) => {
                match EvtHandle::create_bookmark(Some(&to_wide_nul(xml)?)) {
                    Ok(bookmark) => (bookmark, true),
                    Err(err) => {
                        bookmark_reset = Some(err.raw_os_error().unwrap_or(0).cast_unsigned());
                        (EvtHandle::create_bookmark(None)?, false)
                    }
                }
            }
        };
        let after = |bookmark| EvtHandle::subscribe(&signal, &channel_w, &query_w, bookmark);
        let sub = match after(has_bookmark.then_some(&bookmark)) {
            Err(code) if has_bookmark && is_bad_bookmark(code) => {
                let sub = after(None);
                bookmark_reset = Some(code);
                (bookmark, has_bookmark) = (EvtHandle::create_bookmark(None)?, false);
                sub
            }
            result => result,
        }
        .map_err(win_error)?;

        Ok(Self {
            channel_w,
            query_w,
            signal,
            sub,
            bookmark,
            has_bookmark,
            // (Windows only gives a signal once somebody has read to the end)
            draining: true,
            batch_size: MAX_BATCH,
            include_message: true,
            bookmark_reset,
            unreadable: None,
            xml_buf: vec![0u16; INITIAL_UTF16_LEN],
            msg_buf: Vec::new(),
            publishers: PublisherCache::default(),
        })
    }

    /// Whether [`Subscription::bookmark`] is at an event.
    pub const fn has_bookmark(&self) -> bool {
        self.has_bookmark
    }

    /// Choose whether [`Subscription::next`] formats publisher messages with `EvtFormatMessage`.
    pub fn set_include_message(&mut self, include: bool) {
        self.include_message = include;
    }

    /// Returns the Windows error code once if a stale or missing bookmark caused a fallback to
    /// the oldest record.
    pub fn take_bookmark_reset(&mut self) -> Option<u32> {
        self.bookmark_reset.take()
    }

    /// How many events could not be read since the last call, and the last reason.
    pub fn take_unreadable(&mut self) -> Option<(usize, io::Error)> {
        self.unreadable.take()
    }

    /// Wait for the next batch of events (up to 31) or `stop`.
    ///
    /// Returns `Ok(false)` when `stop` is signaled, or `Ok(true)` with zero or more events in
    /// `out` (`out` is empty when `timeout` elapses with no new events).
    ///
    /// # Errors
    /// Returns the OS error if waiting, reading events, rendering XML, or updating the bookmark
    /// fails.
    pub fn next(
        &mut self,
        stop: &StopEvent,
        timeout: Duration,
        out: &mut Vec<Event>,
    ) -> io::Result<bool> {
        out.clear();
        let deadline = Instant::now().checked_add(timeout);
        let mut stale_retries = 0u8;
        loop {
            if stop.is_signaled() {
                return Ok(false);
            }
            if !self.draining {
                let wait_ms = match deadline {
                    Some(end) => {
                        let Some(rem) = end.checked_duration_since(Instant::now()) else {
                            return Ok(true);
                        };
                        duration_to_win_ms(rem)
                    }
                    None => duration_to_win_ms(timeout),
                };
                let handles = [stop.raw(), self.signal.raw()];
                // SAFETY: `handles` contains two valid event handles alive for this call.
                let waited = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, wait_ms) };
                if waited == WAIT_OBJECT_0 {
                    return Ok(false);
                }
                if waited == WAIT_TIMEOUT {
                    return Ok(true);
                }
                if waited != WAIT_OBJECT_0 + 1 {
                    return Err(io::Error::last_os_error());
                }
                // Reset before reading so events arriving during EvtNext re-signal the handle.
                self.reset_signal();
                self.draining = true;
            }

            match self.pull_batch(out, &mut stale_retries)? {
                PullOutcome::Events | PullOutcome::Late => return Ok(true),
                PullOutcome::NoMore => {
                    self.draining = false;
                    if timeout.is_zero() {
                        return Ok(true);
                    }
                }
                PullOutcome::Resubscribed => {}
            }
        }
    }

    /// Render the current bookmark as XML so a restart can continue after the last batch.
    ///
    /// # Errors
    /// Returns the OS error if `EvtRender` fails.
    pub fn bookmark(&mut self) -> io::Result<String> {
        render_utf16(
            self.bookmark.raw(),
            EvtRenderBookmark.flag(),
            &mut self.xml_buf,
        )
    }

    fn pull_batch(
        &mut self,
        out: &mut Vec<Event>,
        stale_retries: &mut u8,
    ) -> io::Result<PullOutcome> {
        let mut raw: [EVT_HANDLE; MAX_BATCH] = [0; MAX_BATCH];
        let mut returned = 0u32;
        let want = u32::try_from(self.batch_size).unwrap_or(1);
        // SAFETY: `self.sub` is a valid subscription handle, `raw` has room for at least
        // `want` handles (`self.batch_size <= MAX_BATCH`), and `returned` is a valid out-pointer.
        let ok = unsafe {
            EvtNext(
                self.sub.raw(),
                want,
                raw.as_mut_ptr(),
                NEXT_TIMEOUT_MS,
                0,
                &raw mut returned,
            )
        };
        let count = usize::try_from(returned).unwrap_or(0).min(self.batch_size);
        let handles = EventHandles {
            handles: raw,
            len: count,
        };

        if ok == 0 {
            // SAFETY: `GetLastError` reads the thread-local error code set by `EvtNext`.
            let code = unsafe { GetLastError() };
            if code == RPC_S_INVALID_BOUND && self.batch_size > 1 {
                drop(handles);
                self.batch_size = (self.batch_size / 2).max(1);
                self.resubscribe_after_last_bookmark()?;
                return Ok(PullOutcome::Resubscribed);
            }
            if code == ERROR_EVT_QUERY_RESULT_STALE && *stale_retries == 0 {
                drop(handles);
                *stale_retries = 1;
                self.resubscribe_from_oldest(code)?;
                return Ok(PullOutcome::Resubscribed);
            }
            if code == ERROR_TIMEOUT && handles.len == 0 {
                return Ok(PullOutcome::Late);
            }
            let no_more = code == ERROR_NO_MORE_ITEMS
                || code == ERROR_TIMEOUT
                || (code == ERROR_INVALID_OPERATION && handles.len == 0);
            if !no_more {
                return Err(win_error(code));
            }
            if handles.len == 0 {
                return Ok(PullOutcome::NoMore);
            }
        }

        if handles.len == 0 {
            return Ok(PullOutcome::NoMore);
        }

        out.reserve(handles.len);
        for &ev in handles.as_slice() {
            let xml = match render_utf16(ev, EvtRenderEventXml.flag(), &mut self.xml_buf) {
                Ok(xml) => xml,
                // One bad event must not stop the channel for good.
                Err(err) => {
                    let count = self.unreadable.as_ref().map_or(0, |(count, _)| *count);
                    self.unreadable = Some((count + 1, err));
                    continue;
                }
            };
            let message = if self.include_message {
                extract_provider_name(&xml)
                    .and_then(|name| self.publishers.format_event(&name, ev, &mut self.msg_buf))
            } else {
                None
            };
            out.push(Event { xml, message });
        }

        if let Some(&last) = handles.as_slice().last() {
            self.update_bookmark(last)?;
        }
        Ok(PullOutcome::Events)
    }

    fn update_bookmark(&mut self, event: EVT_HANDLE) -> io::Result<()> {
        // SAFETY: `self.bookmark` is a valid bookmark handle and `event` is a valid event handle.
        let ok = unsafe { EvtUpdateBookmark(self.bookmark.raw(), event) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        self.has_bookmark = true;
        Ok(())
    }

    fn reset_signal(&self) {
        // SAFETY: `self.signal` is a valid manual-reset event handle owned by `self`.
        unsafe {
            let _ = ResetEvent(self.signal.raw());
        }
    }

    fn resubscribe_after_last_bookmark(&mut self) -> io::Result<()> {
        self.reset_signal();
        let bookmark = self.has_bookmark.then_some(&self.bookmark);
        match EvtHandle::subscribe(&self.signal, &self.channel_w, &self.query_w, bookmark) {
            Ok(sub) => self.sub = sub,
            Err(code) if self.has_bookmark && is_bad_bookmark(code) => {
                return self.resubscribe_from_oldest(code);
            }
            Err(code) => return Err(win_error(code)),
        }
        Ok(())
    }

    fn resubscribe_from_oldest(&mut self, reason: u32) -> io::Result<()> {
        self.reset_signal();
        let fresh = EvtHandle::create_bookmark(None)?;
        self.sub = EvtHandle::subscribe(&self.signal, &self.channel_w, &self.query_w, None)
            .map_err(win_error)?;
        self.bookmark = fresh;
        self.has_bookmark = false;
        self.bookmark_reset = Some(reason);
        Ok(())
    }
}

fn render_utf16(handle: EVT_HANDLE, flags: u32, buf: &mut Vec<u16>) -> io::Result<String> {
    if buf.len() < INITIAL_UTF16_LEN {
        buf.resize(INITIAL_UTF16_LEN, 0);
    }
    let mut used = 0u32;
    let mut prop_count = 0u32;
    let mut byte_cap = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(u32::MAX);
    // SAFETY: `handle` is a valid `EVT_HANDLE`, `buf` holds `byte_cap` writable bytes, and
    // `used`/`prop_count` are valid out-pointers.
    let mut ok = unsafe {
        EvtRender(
            0,
            handle,
            flags,
            byte_cap,
            buf.as_mut_ptr().cast(),
            &raw mut used,
            &raw mut prop_count,
        )
    };
    if ok == 0 {
        // SAFETY: `GetLastError` reads the thread-local error code set by `EvtRender`.
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return Err(win_error(code));
        }
        let needed = usize::try_from(used).unwrap_or(0).div_ceil(2).max(1);
        if needed > MAX_EVENT_UTF16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "rendered Windows event exceeds buffer limit",
            ));
        }
        buf.resize(needed, 0);
        byte_cap = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(u32::MAX);
        // SAFETY: `buf` was resized to at least `used` bytes (`needed * 2`).
        ok = unsafe {
            EvtRender(
                0,
                handle,
                flags,
                byte_cap,
                buf.as_mut_ptr().cast(),
                &raw mut used,
                &raw mut prop_count,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let units = (usize::try_from(used).unwrap_or(0) / 2).min(buf.len());
    let text = decode_utf16_trimmed(&buf[..units]);
    if buf.capacity() > MAX_RETAINED_UTF16 {
        *buf = vec![0u16; INITIAL_UTF16_LEN];
    }
    Ok(text)
}

fn format_message(metadata: EVT_HANDLE, event: EVT_HANDLE, buf: &mut Vec<u16>) -> Option<String> {
    if buf.len() < INITIAL_UTF16_LEN {
        buf.resize(INITIAL_UTF16_LEN, 0);
    }
    let mut used = 0u32;
    let mut char_cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let flags = EvtFormatMessageEvent.flag();
    // SAFETY: `metadata` and `event` are valid `EVT_HANDLE`s, `buf` holds `char_cap`
    // writable `u16` elements, `values` is null with `valuecount = 0`, and `used` is valid.
    let mut ok = unsafe {
        EvtFormatMessage(
            metadata,
            event,
            0,
            0,
            ptr::null(),
            flags,
            char_cap,
            buf.as_mut_ptr(),
            &raw mut used,
        )
    };
    if ok == 0 {
        // SAFETY: `GetLastError` reads the thread-local error code set by `EvtFormatMessage`.
        let code = unsafe { GetLastError() };
        if code != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        let needed = usize::try_from(used).ok()?;
        if needed == 0 || needed > MAX_EVENT_UTF16 {
            return None;
        }
        buf.resize(needed, 0);
        char_cap = u32::try_from(buf.len()).ok()?;
        // SAFETY: `buf` was resized to at least `used` UTF-16 code units.
        ok = unsafe {
            EvtFormatMessage(
                metadata,
                event,
                0,
                0,
                ptr::null(),
                flags,
                char_cap,
                buf.as_mut_ptr(),
                &raw mut used,
            )
        };
        if ok == 0 {
            return None;
        }
    }
    let units = usize::try_from(used).unwrap_or(0).min(buf.len());
    let raw = decode_utf16_trimmed(&buf[..units]);
    if buf.capacity() > MAX_RETAINED_UTF16 {
        *buf = vec![0u16; INITIAL_UTF16_LEN];
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn extract_provider_name(xml: &str) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<Provider") {
        let start = pos + rel + "<Provider".len();
        let after = &xml[start..];
        let next = after.as_bytes().first().copied()?;
        if !next.is_ascii_whitespace() {
            pos = start;
            continue;
        }
        let gt = after.find('>')?;
        let attrs = &after[..gt];
        return extract_attr(attrs, "Name");
    }
    None
}

fn extract_attr(attrs: &str, name: &str) -> Option<String> {
    let mut rest = attrs;
    while let Some(eq) = rest.find('=') {
        let key = rest[..eq].split_ascii_whitespace().next_back()?;
        let after_eq = rest[eq + 1..].trim_start();
        let quote = after_eq.as_bytes().first().copied()?;
        if quote != b'"' && quote != b'\'' {
            rest = after_eq;
            continue;
        }
        let val_start = &after_eq[1..];
        let close = val_start.find(char::from(quote))?;
        let val = &val_start[..close];
        if key == name {
            return Some(unescape_xml(val));
        }
        rest = &val_start[close + 1..];
    }
    None
}

fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let decoded = match &after[..semi] {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, EVENTLOG_INFORMATION_TYPE, RegisterEventSourceW, ReportEventW,
    };

    struct EventSource(HANDLE);

    impl EventSource {
        fn register(name: &str) -> io::Result<Self> {
            let name_w = to_wide_nul(name)?;
            // SAFETY: Null server targets the local host; `name_w` is NUL-terminated UTF-16.
            let handle = unsafe { RegisterEventSourceW(ptr::null(), name_w.as_ptr()) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(handle))
        }

        fn report(&self, event_id: u32, text: &str) -> io::Result<()> {
            let text_w = to_wide_nul(text)?;
            let strings = [text_w.as_ptr()];
            // SAFETY: `self.0` is a valid event source handle and `strings` holds one
            // NUL-terminated UTF-16 pointer alive for this call.
            let ok = unsafe {
                ReportEventW(
                    self.0,
                    EVENTLOG_INFORMATION_TYPE,
                    0,
                    event_id,
                    ptr::null_mut(),
                    1,
                    0,
                    strings.as_ptr(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for EventSource {
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned by `RegisterEventSourceW` and is closed once here.
            unsafe {
                let _ = DeregisterEventSource(self.0);
            }
        }
    }

    #[test]
    fn extract_provider_name_handles_single_and_double_quotes() {
        let single = "<System><Provider Name='Microsoft-Windows-Security-Auditing'/></System>";
        assert_eq!(
            extract_provider_name(single).as_deref(),
            Some("Microsoft-Windows-Security-Auditing")
        );
        let double = r#"<Event><System><Provider Name="A &amp; B"/></System></Event>"#;
        assert_eq!(extract_provider_name(double).as_deref(), Some("A & B"));
    }

    #[test]
    fn application_subscription_reads_in_order_and_resumes_after_bookmark() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tag = format!("hallow-winevt-{}-{nanos}", std::process::id());
        let first_batch = [format!("{tag}-0"), format!("{tag}-1"), format!("{tag}-2")];
        let second_batch = [format!("{tag}-3"), format!("{tag}-4")];

        let poll = Duration::from_millis(200);
        let stop1 = StopEvent::new().unwrap();
        let start = Start::Future;
        let mut sub1 = Subscription::open("Application", "*", start).unwrap();
        let source = EventSource::register("HallowWinEventsTest").unwrap();

        for (idx, msg) in first_batch.iter().enumerate() {
            let id = 1000 + u32::try_from(idx).unwrap();
            source.report(id, msg).unwrap();
        }

        let mut seen1 = Vec::new();
        let mut events = Vec::new();
        let deadline1 = Instant::now() + Duration::from_secs(10);
        while seen1.len() < first_batch.len() && Instant::now() < deadline1 {
            assert!(sub1.next(&stop1, poll, &mut events).unwrap());
            for ev in &events {
                if let Some(m) = first_batch.iter().find(|m| ev.xml.contains(m.as_str())) {
                    seen1.push(m.clone());
                }
            }
        }
        assert_eq!(seen1, first_batch);

        let bookmark = sub1.bookmark().unwrap();
        assert!(bookmark.contains("BookmarkList"), "{bookmark}");

        stop1.signal();
        assert!(!sub1.next(&stop1, poll, &mut events).unwrap());
        drop(sub1);

        // Write two more events while no subscription is open.
        for (idx, msg) in second_batch.iter().enumerate() {
            let id = 2000 + u32::try_from(idx).unwrap();
            source.report(id, msg).unwrap();
        }

        let stop2 = StopEvent::new().unwrap();
        let resume = Start::AfterBookmark(&bookmark);
        let mut sub2 = Subscription::open("Application", "*", resume).unwrap();
        assert!(sub2.take_bookmark_reset().is_none());

        let mut seen2 = Vec::new();
        let deadline2 = Instant::now() + Duration::from_secs(10);
        while seen2.len() < second_batch.len() && Instant::now() < deadline2 {
            assert!(sub2.next(&stop2, poll, &mut events).unwrap());
            for ev in &events {
                if ev.xml.contains(&tag) {
                    for candidate in first_batch.iter().chain(second_batch.iter()) {
                        if ev.xml.contains(candidate.as_str()) {
                            seen2.push(candidate.clone());
                        }
                    }
                }
            }
        }
        // Poll once more briefly to confirm no duplicates arrive.
        let _ = sub2.next(&stop2, poll, &mut events).unwrap();
        for ev in &events {
            if ev.xml.contains(&tag) {
                seen2.push(ev.xml.clone());
            }
        }
        assert_eq!(seen2, second_batch);

        stop2.signal();
    }
}
