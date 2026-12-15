import AppKit
import Darwin
import MavlessokAppKit

@main
@MainActor
enum MavlessokAppEntryPoint {
    static func main() {
        // Never terminate on SIGPIPE when a peer disconnects mid-write.
        Darwin.signal(SIGPIPE, SIG_IGN)

        let application = NSApplication.shared
        let delegate = AppLifecycleDelegate()
        application.setActivationPolicy(.regular)
        application.delegate = delegate
        withExtendedLifetime(delegate) {
            application.run()
        }
    }
}
