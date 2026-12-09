"""macOS menu bar item for the local GUI.

The GUI is a small web server. Closing the browser window does not stop it, so on macOS a menu bar item shows that nsviz
is running and offers "Open window" and "Quit nsviz". The item needs the PyObjC bindings for Cocoa (``pyobjc-framework-Cocoa``).
This is the only place where the project goes beyond the Python standard library, it is optional and used on macOS only:
without the bindings (or with ``--no-tray``) the GUI behaves as before and is closed with Ctrl+C or the button in the page.
"""
from __future__ import annotations

import signal
import sys
from typing import Callable

TEXTS = {
    "en": {
        "status": "nsviz {version} is running (port {port})",
        "tooltip": "nsviz {version} - local web server on port {port}. Click for the menu.",
        "open": "Open window",
        "quit": "Quit nsviz",
    },
    "de": {
        "status": "nsviz {version} läuft (Port {port})",
        "tooltip": "nsviz {version} - lokaler Webserver auf Port {port}. Klicken für das Menü.",
        "open": "Fenster öffnen",
        "quit": "nsviz beenden",
    },
}


def texts(lang: str) -> dict[str, str]:
    """Menu texts for a language tag such as "de-DE"; English for anything else."""
    return TEXTS.get((lang or "en").lower().replace("_", "-").split("-")[0], TEXTS["en"])


def available() -> bool:
    """True on macOS when the Cocoa bindings can be imported."""
    if sys.platform != "darwin":
        return False
    try:
        import AppKit  # noqa: F401
        import Foundation  # noqa: F401
        import objc  # noqa: F401
        from PyObjCTools import AppHelper  # noqa: F401
        _ = (AppKit, Foundation, objc, AppHelper)  # referenced, so the lint does not flag the availability probe
    except ImportError:
        return False
    return True


def system_language() -> str:
    """First preferred language of the user in macOS, for example "de-DE"; "en" if it cannot be read."""
    try:
        from Foundation import NSLocale
        return str(NSLocale.preferredLanguages()[0])
    except Exception:  # noqa: BLE001 - any problem: fall back to English
        return "en"


class MenuBar:
    """Menu bar item. ``run`` blocks the calling thread, which must be the main thread, until the user quits.

    ``on_open`` opens the browser window, ``on_quit`` stops the server and removes its temporary files; it is called once
    on the main thread right before the process ends.
    """

    def __init__(self, version: str, port: int, on_open: Callable[[], None], on_quit: Callable[[], None], lang: str = "en") -> None:
        self.version, self.port, self.on_open, self.on_quit = version, port, on_open, on_quit
        self.t = texts(lang)
        self._app = None
        self._keep: list = []
        self._quit_done = False

    def run(self) -> None:  # pragma: no cover - needs macOS
        import objc
        from AppKit import (NSApplication, NSApplicationActivationPolicyAccessory, NSImage, NSMenu, NSMenuItem, NSObject,
                            NSStatusBar, NSVariableStatusItemLength)
        from Foundation import NSTimer

        owner = self

        class Delegate(NSObject):
            def openWindow_(self, _sender):
                owner.on_open()

            def quitApp_(self, _sender):
                NSApplication.sharedApplication().terminate_(None)

            def applicationShouldHandleReopen_hasVisibleWindows_(self, _app, _flag):
                # second start of the app (double-click, Dock, Spotlight) while it is running: show the window again
                owner.on_open()
                return False

            def applicationWillTerminate_(self, _note):
                owner._finish()

            def tick_(self, _timer):
                pass  # wakes the Python interpreter regularly so that Ctrl+C (SIGINT) is handled

        app = NSApplication.sharedApplication()
        self._app = app
        app.setActivationPolicy_(NSApplicationActivationPolicyAccessory)  # no Dock icon, no app menu
        delegate = Delegate.alloc().init()
        app.setDelegate_(delegate)

        menu = NSMenu.alloc().init()
        menu.setAutoenablesItems_(False)
        status = menu.addItemWithTitle_action_keyEquivalent_(self.t["status"].format(version=self.version, port=self.port), None, "")
        status.setEnabled_(False)
        menu.addItem_(NSMenuItem.separatorItem())
        item_open = menu.addItemWithTitle_action_keyEquivalent_(self.t["open"], "openWindow:", "")
        item_open.setTarget_(delegate)
        item_quit = menu.addItemWithTitle_action_keyEquivalent_(self.t["quit"], "quitApp:", "q")
        item_quit.setTarget_(delegate)

        bar_item = NSStatusBar.systemStatusBar().statusItemWithLength_(NSVariableStatusItemLength)
        button = bar_item.button()
        image = None
        symbol = getattr(NSImage, "imageWithSystemSymbolName_accessibilityDescription_", None)
        if symbol is not None:  # SF Symbols, macOS 11 and later; the name is not a promise, a missing symbol gives None
            image = symbol("point.3.connected.trianglepath.dotted", "nsviz")
        if image is not None:
            image.setTemplate_(True)  # follows light/dark menu bar
            button.setImage_(image)
        else:
            button.setTitle_("nsviz")
        button.setToolTip_(self.t["tooltip"].format(version=self.version, port=self.port))
        bar_item.setMenu_(menu)

        timer = NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(0.5, delegate, objc.selector(delegate.tick_, signature=b"v@:@"), None, True)
        signal.signal(signal.SIGINT, lambda *_: app.terminate_(None))
        signal.signal(signal.SIGTERM, lambda *_: app.terminate_(None))
        self._keep = [delegate, menu, bar_item, timer]  # keep references: Cocoa does not own them for us
        app.run()
        self._finish()

    def stop(self) -> None:  # pragma: no cover - needs macOS
        """Quit from another thread (the "Quit" button in the web page)."""
        from PyObjCTools import AppHelper
        app = self._app
        if app is not None:
            AppHelper.callAfter(app.terminate_, None)

    def _finish(self) -> None:
        if not self._quit_done:
            self._quit_done = True
            self.on_quit()
