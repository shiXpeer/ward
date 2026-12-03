import Foundation
import UserNotifications

// Explicit destinations, including a narrow fallback for alerts delivered by
// older Ward versions before navigation metadata was attached.
enum WardNotificationDestination: String, Sendable {
    case applications, findings, threats, servers, settings, wardUpdate, projects
    static let key = "ward.destination"
    var page: String {
        switch self {
        case .applications: return "local:applications"
        case .findings: return "local:findings"
        case .threats: return "threats"
        case .projects: return "project-inspection"
        case .servers: return "servers"
        case .settings: return "settings"
        case .wardUpdate: return "home"
        }
    }
    static func resolve(identifier: String, title: String, userInfo: [AnyHashable: Any], action: String) -> Self? {
        guard action == UNNotificationDefaultActionIdentifier || action == "ward.self-update.install" else { return nil }
        if let value = userInfo[key] as? String, let destination = Self(rawValue: value) { return destination }
        if identifier == "ward.self-update" { return .wardUpdate }
        switch title {
        case "Updates available": return .applications
        case "New security findings": return .findings
        case "New server findings": return .servers
        case "Ward notifications": return .settings
        default: return nil
        }
    }
}
struct WardNotificationInbox {
    private(set) var pending: WardNotificationDestination?
    mutating func enqueue(_ destination: WardNotificationDestination) { pending = destination }
    mutating func take(ready: Bool) -> WardNotificationDestination? {
        guard ready else { return nil }
        defer { pending = nil }
        return pending
    }
}
