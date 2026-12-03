import Foundation

struct ThreatDiagnosticResult: Codable, Identifiable {
    let version: Int
    let source, advisory_id: String
    let publication_revision: Int64
    let started_at, finished_at: String
    let status, summary: String
    let matches, review, coverage_gaps: Int
    let recipe_id: String?
    let recipe_revision: Int?
    let evidence: [Evidence]
    let compromise: String
    var scope: String? = nil
    var version_status: String? = nil
    var configuration_status: String? = nil
    let components: [MatchedComponent]?
    let omitted_matches: Int?
    struct MatchedComponent: Codable { let component, version, origin, status: String }
    struct Evidence: Codable { let check_id, kind, status, detail: String; var observed: String? = nil }
    var id: String { source + "\u{1f}" + advisory_id }
    var completed: Bool {
        [1, 2].contains(version) && ["conditions_observed", "condition_not_observed", "not_observed", "needs_review", "inconclusive", "vulnerable_version", "indicators_observed"].contains(status) && finished != nil
    }
    var finished: Date? { ThreatPublication.date(finished_at) }
    func isCurrent(publication: ThreatPublication?, report: Report?, now: Date = Date()) -> Bool {
        guard [1, 2].contains(version), let publication, publication.revision == publication_revision,
              publication.expiry.map({ $0 > now }) == true, let finished,
              finished <= now.addingTimeInterval(60), now.timeIntervalSince(finished) < 86400 else { return false }
        if let report, let generated = ThreatPublication.date(report.generated_at), generated > finished {
            // A routine rescan must not erase a still-valid version-only result.
            // Configuration observations cannot be revalidated by an inventory-only scan.
            if recipe_id != nil { return false }
            if let components, !components.isEmpty {
                guard let current = report.components else { return false }
                let installed = Set(current.map { [$0.name, $0.version, $0.origin] })
                guard components.allSatisfy({ installed.contains([$0.component, $0.version, $0.origin]) }) else { return false }
            } else if report.findings.contains(where: { $0.source == source && $0.id == advisory_id && ["affected", "review"].contains($0.status) }) {
                return false
            }
        }
        return true
    }
    var title: String {
        switch status {
        case "indicators_observed": return "Suspicious traces found"
        case "vulnerable_version": return "Affected version found"
        case "conditions_observed": return "Action recommended"
        case "condition_not_observed": return "Not found in this check"
        case "not_observed": return "No matches in checked software"
        case "failed": return "Check did not finish"
        case "inconclusive": return "Could not fully check"
        default: return "Needs review"
        }
    }
    var plainSummary: String {
        if version == 2 { return summary }
        switch status {
        case "conditions_observed": return "The installed version and checked conditions match. Review the fix."
        case "condition_not_observed": return "This check did not confirm the issue. Other risks may remain."
        case "not_observed": return "No match was found within this check's coverage."
        case "failed": return "Try again. This result does not establish safety."
        case "inconclusive": return "Some software or conditions could not be checked."
        default: return "The version may be affected. Operating conditions still need checking."
        }
    }
}

// Own read-only agent subprocess; bounded output and hard deadline, never a shell.
func diagnosticAgentJSON(_ agent: URL, arguments: [String], seconds: Int = 150,
                         limit: Int = 2 * 1024 * 1024,
                         event: (@MainActor @Sendable (ThreatCheckEvent) -> Void)? = nil,
                         started: (@MainActor @Sendable (Process) -> Void)? = nil) async throws -> Data {
    try await Task.detached {
        let process = Process(), pipe = Pipe()
        process.executableURL = agent; process.arguments = arguments
        process.standardOutput = pipe; process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        try process.run()
        if let started { await started(process) }
        let timeout = Task {
            try await Task.sleep(for: .seconds(seconds))
            if process.isRunning { _ = kill(process.processIdentifier, SIGKILL) }
        }
        defer {
            timeout.cancel()
            if process.isRunning { _ = kill(process.processIdentifier, SIGKILL); process.waitUntilExit() }
        }
        try pipe.fileHandleForWriting.close()
        var data = Data()
        var pending = Data()
        var eventCount = 0
        while let chunk = try pipe.fileHandleForReading.read(upToCount: 8192), !chunk.isEmpty {
            guard data.count + chunk.count <= limit else {
                _ = kill(process.processIdentifier, SIGKILL); process.waitUntilExit()
                throw WardError("Check output exceeded the limit.")
            }
            data.append(chunk)
            if let event {
                pending.append(chunk)
                while let end = pending.firstIndex(of: 10) {
                    let line = Data(pending[..<end]); pending.removeSubrange(...end)
                    guard eventCount < 64 else { _ = kill(process.processIdentifier, SIGKILL); throw WardError("Too many check events.") }
                    let value = try JSONDecoder().decode(ThreatCheckEvent.self, from: line)
                    eventCount += 1
                    await event(value)
                }
            }
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw WardError("Could not finish the check. Update the database and try again.") }
        return data
    }.value
}

struct ThreatCheckEvent: Decodable, Sendable {
    let type: String
    var id, kind, status, detail: String?
    static func finalResult(_ data: Data) throws -> ThreatDiagnosticResult {
        let lines = data.split(separator: 10)
        guard let last = lines.last else { throw WardError("Check returned no result.") }
        struct Final: Decodable { let type: String; let result: ThreatDiagnosticResult? }
        let value = try JSONDecoder().decode(Final.self, from: Data(last))
        guard value.type == "result", let result = value.result else { throw WardError("Check did not finish.") }
        return result
    }
    static func title(_ kind: String) -> String {
        switch kind {
        case "inventory": return "Read installed software"
        case "version_matching", "installed_version": return "Check affected versions"
        case "extension_version": return "Read extension version"
        case "runtime_overrides": return "Check custom runtime settings"
        case "java_runtime_build": return "Check runtime security build"
        case "jks_subjects": return "Inspect trusted certificates"
        case "chromium_crlset": return "Check browser certificate blocks"
        case "metadata_version": return "Read component version"
        case "isolated_cli_version": return "Read isolated tool version"
        case "credential_approvals": return "Read approved credential destinations"
        case "credential_destinations": return "Compare kit credential destinations"
        case "user_file_contains", "user_file_sha256": return "Inspect published traces"
        case "workspace_file_contains": return "Review project configuration"
        case "workspace_file_md5": return "Check known payload fingerprints"
        case "host_architecture": return "Check processor type"
        case "component_binary_bits": return "Inspect library compatibility"
        case "listener": return "Check the local service"
        case "json_boolean": return "Read the relevant setting"
        default: return "Check an operating condition"
        }
    }
    static func outcome(_ status: String) -> String {
        switch status {
        case "completed": return "Completed"
        case "running": return "Checking…"
        case "absent", "condition_not_observed": return "Risk condition not found"
        case "not_observed": return "No matching versions found"
        case "present": return "Risk condition is present"
        case "needs_review": return "Version needs closer review"
        case "conditions_observed": return "Issue conditions match"
        case "failed": return "Could not complete"
        default: return "Could not fully verify"
        }
    }
}

// Preview and execution use the same argument vector; preview never invokes a shell.
enum ThreatCheckCommand {
    static func arguments(source: String, id: String, options: [String]) -> [String] {
        ["diagnose", "-diagnostic-events", "-source", source, "-id", id] + options
    }
    static func shell(agent: String, arguments: [String]) -> String {
        ([agent] + arguments).map(ServerEnrollmentCommand.quote).joined(separator: " ")
    }
}
