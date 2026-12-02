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
    let components: [MatchedComponent]?
    let omitted_matches: Int?
    struct MatchedComponent: Codable { let component, version, origin, status: String }
    struct Evidence: Codable { let check_id, kind, status, detail: String }
    var id: String { source + "\u{1f}" + advisory_id }
    var finished: Date? { ThreatPublication.date(finished_at) }
    func isCurrent(publication: ThreatPublication?, report: Report?, now: Date = Date()) -> Bool {
        guard version == 1, let publication, publication.revision == publication_revision,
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
        case "conditions_observed": return "Action recommended"
        case "condition_not_observed": return "Not found in this check"
        case "not_observed": return "No matches in checked software"
        case "failed": return "Check did not finish"
        case "inconclusive": return "Could not fully check"
        default: return "Needs review"
        }
    }
    var plainSummary: String {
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
        defer { timeout.cancel() }
        try pipe.fileHandleForWriting.close()
        var data = Data()
        while let chunk = try pipe.fileHandleForReading.read(upToCount: 8192), !chunk.isEmpty {
            guard data.count + chunk.count <= limit else {
                _ = kill(process.processIdentifier, SIGKILL); process.waitUntilExit()
                throw WardError("Check output exceeded the limit.")
            }
            data.append(chunk)
        }
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw WardError("Could not finish the check. Update the database and try again.") }
        return data
    }.value
}
