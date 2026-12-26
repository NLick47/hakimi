//! Restores the hidden window when the app is reactivated on macOS.

pub fn install(before_show: impl Fn() + 'static) -> bool {
    imp::install(before_show)
}

#[cfg(target_os = "macos")]
fn handle_reopen() {
    imp::before_show();
    imp::show_hidden_window();
}

#[cfg(target_os = "macos")]
mod imp {
    use std::cell::RefCell;
    use std::rc::Rc;

    use objc2::rc::Retained;
    use objc2::runtime::{Bool, NSObject, NSObjectProtocol, ProtocolObject};
    use objc2::{define_class, msg_send, MainThreadMarker, MainThreadOnly};
    use objc2_app_kit::{NSApplication, NSApplicationDelegate, NSWindow};

    thread_local! {
        static BEFORE_SHOW: RefCell<Option<Rc<dyn Fn()>>> = const { RefCell::new(None) };
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "HakimiAppDelegate"]
        struct AppDelegate;

        unsafe impl NSObjectProtocol for AppDelegate {}

        unsafe impl NSApplicationDelegate for AppDelegate {
            #[unsafe(method(applicationShouldHandleReopen:hasVisibleWindows:))]
            fn application_should_handle_reopen(
                &self,
                _application: &NSApplication,
                _has_visible_windows: bool,
            ) -> Bool {
                // A minimized window counts as "visible" here, so this flag
                // cannot guard restoration — always try to reveal one.
                super::handle_reopen();
                Bool::YES
            }
        }
    );

    pub(super) fn before_show() {
        let callback = BEFORE_SHOW.with(|slot| slot.borrow().clone());
        if let Some(callback) = callback {
            callback();
        }
    }

    pub(super) fn show_hidden_window() {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);

        let mut hidden: Option<Retained<NSWindow>> = None;
        let mut target: Option<Retained<NSWindow>> = None;
        for window in app.windows().iter() {
            if window.title().to_string() != crate::WINDOW_TITLE {
                continue;
            }
            // Prefer a minimized window over a merely hidden one.
            if window.isMiniaturized() {
                target = Some(window);
                break;
            }
            if !window.isVisible() && hidden.is_none() {
                hidden = Some(window);
            }
        }
        let Some(window) = target.or(hidden) else {
            return;
        };
        if window.isMiniaturized() {
            window.deminiaturize(None);
        }
        window.makeKeyAndOrderFront(None);
        crate::activate_app();
    }

    pub(super) fn install(before_show: impl Fn() + 'static) -> bool {
        BEFORE_SHOW.with(|slot| *slot.borrow_mut() = Some(Rc::new(before_show)));
        let Some(mtm) = MainThreadMarker::new() else {
            return false;
        };
        let app = NSApplication::sharedApplication(mtm);
        let delegate: Retained<AppDelegate> = unsafe { msg_send![AppDelegate::alloc(mtm), init] };
        app.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
        std::mem::forget(delegate);
        true
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub(super) fn install(_before_show: impl Fn() + 'static) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn install_is_a_no_op_off_macos() {
        assert!(!super::install(|| {}));
    }
}
