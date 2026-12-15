import AppKit
import MavlessokAppKit

@main
@MainActor
enum MavlessokAppEntryPoint {
    static func main() {
        let application = NSApplication.shared
        let delegate = AppLifecycleDelegate()
        application.setActivationPolicy(.regular)
        application.delegate = delegate
        withExtendedLifetime(delegate) {
            application.run()
        }
    }
}
