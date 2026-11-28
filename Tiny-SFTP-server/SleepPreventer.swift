import Foundation
import IOKit.pwr_mgt

/// Manages system sleep prevention using macOS IOKit power assertions while the SFTP server is active.
@MainActor
class SleepPreventer {
    static let shared = SleepPreventer()
    
    private var assertionID: IOPMAssertionID = 0
    private var isPreventingSleep = false
    private var activityToken: NSObjectProtocol?
    
    /// Requests a power management assertion to prevent idle system sleep (matching `caffeinate`), while allowing the display to dim and turn off after inactivity.
    func startPreventingSleep() {
        guard !isPreventingSleep else { return }
        
        let reason = "Tiny SFTP Server is running"
        let reasonForActivity = reason as CFString
        let success = IOPMAssertionCreateWithName(
            kIOPMAssertPreventUserIdleSystemSleep as CFString,
            IOPMAssertionLevel(kIOPMAssertionLevelOn),
            reasonForActivity,
            &assertionID
        )
        
        if success == kIOReturnSuccess {
            isPreventingSleep = true
            activityToken = ProcessInfo.processInfo.beginActivity(
                options: .userInitiatedAllowingIdleSystemSleep,
                reason: reason
            )
            #if DEBUG
            print("Sleep prevention activated.")
            #endif
        } else {
            #if DEBUG
            print("Failed to activate sleep prevention. Return code: \(success)")
            #endif
        }
    }
    
    /// Releases the active power management assertion, allowing the system to sleep normally.
    func stopPreventingSleep() {
        guard isPreventingSleep else { return }
        
        if let token = activityToken {
            ProcessInfo.processInfo.endActivity(token)
            activityToken = nil
        }
        
        let success = IOPMAssertionRelease(assertionID)
        if success == kIOReturnSuccess {
            assertionID = 0
            isPreventingSleep = false
            #if DEBUG
            print("Sleep prevention released.")
            #endif
        } else {
            #if DEBUG
            print("Failed to release sleep prevention assertion. Return code: \(success)")
            #endif
        }
    }
}
