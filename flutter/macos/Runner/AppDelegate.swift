import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
    var launched = false;
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
      dummy_method_to_enforce_bundling()
    // https://github.com/leanflutter/window_manager/issues/214
    return false
  }
    
    override func applicationShouldOpenUntitledFile(_ sender: NSApplication) -> Bool {
        if (launched) {
            handle_applicationShouldOpenUntitledFile();
        }
        return true
    }
    
    override func applicationDidFinishLaunching(_ aNotification: Notification) {
        launched = true;
        if CommandLine.arguments.contains("--cm") {
            // Pemma Support: this process is the banner shown while a session is open. It has no
            // Dock icon or menu bar, and no Quit, Hide or Hide Others item to reach (Cmd-Q and
            // Cmd-H do nothing). Ending the process some other way still ends the session: the
            // host closes it when the banner's end of the connection goes away.
            NSApp.setActivationPolicy(.accessory)
            removeQuitAndHideItems()
            // On every Space, and not movable off one, so it cannot be put out of sight by
            // switching Spaces. (Windows made later are covered by the timer.)
            keepOnEverySpace()
            Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
                self?.keepOnEverySpace()
            }
        }
        NSApplication.shared.activate(ignoringOtherApps: true);
    }

    private func keepOnEverySpace() {
        for window in NSApp.windows {
            window.collectionBehavior = [.canJoinAllSpaces, .stationary, .fullScreenAuxiliary]
        }
    }

    private func removeQuitAndHideItems() {
        guard let menus = NSApp.mainMenu?.items else { return }
        let refused: [Selector] = [
            #selector(NSApplication.terminate(_:)),
            #selector(NSApplication.hide(_:)),
            #selector(NSApplication.hideOtherApplications(_:)),
        ]
        for menu in menus {
            guard let submenu = menu.submenu else { continue }
            for item in submenu.items.reversed() {
                if let action = item.action, refused.contains(action) {
                    submenu.removeItem(item)
                }
            }
        }
    }
}
