import SwiftUI
import AppKit

// Preserved on feature/projects-skills; hidden while the feature is refined.
enum WardFeatures { static let projectsAndSkills = false }

struct ProjectRulesInfo: Decodable { let version, revision, rules: Int; let excluded: [String]; var path_patterns: [String]? = nil }
struct ProjectInspectionResult: Codable {
    var pending: Bool? = nil
    let version, policy_revision: Int
    let publication_revision: Int64
    let root, started_at, finished_at, status: String
    let files, bytes, excluded, unchecked: Int
    let warnings, exclude_directories: [String]
    let findings: [Finding]
    struct Finding: Codable {
        let rule_id, title, path, kind, reason, advice: String
        let line: Int?
        let references: [String]
    }
    var title: String {
        switch status {
        case "checking": return "Checking remaining files…"
        case "indicator": return "Known suspicious file found"
        case "review": return "Some files need review"
        case "incomplete": return "Check completed with gaps"
        default: return "No rule matches found"
        }
    }
}
private struct ProjectInspectionEvent: Decodable { let type: String; let files: Int?; let result: ProjectInspectionResult? }

// Own bounded offline subprocess. Nothing from a project is executed or uploaded.
func projectAgentJSON(_ agent: URL, arguments: [String],
                      progress: (@MainActor @Sendable (Int) -> Void)? = nil,
                      started: (@MainActor @Sendable (Process) -> Void)? = nil) async throws -> Data {
    try await Task.detached {
        let process = Process(), pipe = Pipe(), errors = Pipe()
        process.executableURL = agent; process.arguments = arguments
        process.standardOutput = pipe; process.standardError = errors
        process.standardInput = FileHandle.nullDevice
        // Drain stderr separately with a bounded retained message; no pipe deadlock.
        let errorRead = Task.detached { () -> Data in
            var data = Data()
            while let chunk = try? errors.fileHandleForReading.read(upToCount: 4096), !chunk.isEmpty {
                if data.count < 4096 { data.append(chunk.prefix(4096 - data.count)) }
            }
            return data
        }
        do { try process.run() } catch { try? errors.fileHandleForWriting.close(); errorRead.cancel(); throw error }
        try pipe.fileHandleForWriting.close(); try errors.fileHandleForWriting.close()
        if let started { await started(process) }
        let timeout = Task { try await Task.sleep(for: .seconds(160)); if process.isRunning { _ = kill(process.processIdentifier, SIGKILL) } }
        defer { timeout.cancel(); if process.isRunning { _ = kill(process.processIdentifier, SIGKILL); process.waitUntilExit() } }
        var all = Data(), pending = Data(), final: ProjectInspectionResult?
        var events = 0
        while let chunk = try pipe.fileHandleForReading.read(upToCount: 8192), !chunk.isEmpty {
            guard all.count + chunk.count <= 2 * 1024 * 1024 else { throw WardError("Project inspection output exceeded its limit.") }
            all.append(chunk)
            if progress != nil {
                pending.append(chunk)
                while let end = pending.firstIndex(of: 10) {
                    events += 1
                    guard events <= 256 else { throw WardError("Project inspection event limit reached.") }
                    let event = try JSONDecoder().decode(ProjectInspectionEvent.self, from: Data(pending[..<end]))
                    pending.removeSubrange(...end)
                    if event.type == "progress", let files = event.files { await progress?(files) }
                    if event.type == "result" { final = event.result }
                }
            }
        }
        process.waitUntilExit()
        let errorData = await errorRead.value
        guard process.terminationStatus == 0 else {
            throw WardError(String(data: errorData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfProjectEmpty ?? "Project check did not finish.")
        }
        if progress != nil {
            guard let final else { throw WardError("Project check returned no completed result.") }
            // Re-encode without coupling the project's event format to threat diagnostics.
            return try JSONEncoder().encode(final)
        }
        return all
    }.value
}
private extension String { var nilIfProjectEmpty: String? { isEmpty ? nil : self } }
struct ProjectInspectionPage: View {
    @ObservedObject var model: WardModel
    private var result: ProjectInspectionResult? { model.projectInspection }
    private var color: Color { result?.status == "indicator" ? .red : result?.status == "no_matches" ? .green : .orange }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(spacing: 24) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Projects & Skills").font(.largeTitle.bold())
                        Text("Check a folder before trusting it. Analysis stays on this Mac.").foregroundStyle(.secondary)
                        if model.inspectingProject {
                            HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Checking files · \(model.projectFiles) inspected").monospacedDigit() }.font(.callout)
                        } else if let rules = model.projectRules {
                            Text("\(rules.rules) signed rules · revision \(rules.revision)").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer(minLength: 8)
                    Button {
                        if model.inspectingProject { model.cancelProjectInspection() }
                        else { Task { await model.inspectProject() } }
                    } label: {
                        Label(model.inspectingProject ? "Cancel check" : "Check a folder…", systemImage: model.inspectingProject ? "stop.circle" : "folder.badge.plus")
                    }.wardGlassButton().wardPointer()
                        .disabled(!model.inspectingProject && (model.busy || model.checkingAppVersions || model.projectRules == nil))
                }.wardBanner(tint: .mint)
                if !model.projectIssue.isEmpty {
                    Label(model.projectIssue, systemImage: "exclamationmark.circle").foregroundStyle(.orange).textSelection(.enabled)
                }
                HStack {
                    Text("Rules from your selected Beacon").font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    Button { Task { await model.localScan(update: true, updateOnly: true); await model.loadProjectInspection() } } label: {
                        Label("Update rules", systemImage: "arrow.clockwise")
                    }.wardGlassButton().wardPointer().disabled(model.busy || model.checkingAppVersions)
                }

                WatchedProjectFoldersView(watcher: model.projectWatch, add: { model.addWatchedProject() }, sourceName: { source in model.beacons.first(where: { $0.id == source })?.name ?? "Source unavailable" }, show: { result, source in
                    model.projectInspection = result; model.projectInspectionSource = source
                })
                if let result {
                    resultView(result)
                } else {
                    VStack(alignment: .leading, spacing: 10) {
                        Label("Choose a project or agent skill folder", systemImage: "folder.badge.questionmark").font(.title3.weight(.semibold))
                        Text("Ward looks for known malicious fingerprints and suspicious combinations of instructions, hooks and code. It never runs files or installs dependencies.").foregroundStyle(.secondary)
                        Text("No matches means the current rules found nothing in the checked files. It does not prove a folder is safe.").font(.callout).foregroundStyle(.secondary)
                    }.padding(20).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 18)
                }
                DisclosureGroup("Scope and limits") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Local static analysis only. No AI, file uploads, URL reputation requests or code execution.")
                        Text("Large folders are checked in resumable batches. Only files matching signed rules are read. Fingerprints: up to 64 MiB per file. Text patterns: up to 512 KiB. The selected root is level 0. Archives are not unpacked; symbolic links are not followed.")
                        Text("Excluded folders: " + (model.projectRules?.excluded ?? []).joined(separator: ", "))
                        Text("Rules update with your signed Beacon database. Inspection does not contact Beacon.")
                    }.font(.callout).foregroundStyle(.secondary).padding(.top, 8)
                }.padding(18).wardGlass(radius: 16)
            }.frame(maxWidth: 1120, alignment: .leading).frame(maxWidth: .infinity, alignment: .leading)
        }.task { await model.loadProjectInspection() }
    }
    private func resultView(_ result: ProjectInspectionResult) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack {
                Label(result.title, systemImage: result.status == "no_matches" ? "checkmark.shield" : "exclamationmark.shield").font(.title3.weight(.semibold)).foregroundStyle(color)
                Spacer()
                Text("\(result.findings.count) findings").foregroundStyle(.secondary)
            }
            if (model.projectInspectionSource == nil || model.projectInspectionSource == model.activeFeed), let revision = model.projectRules?.revision, result.policy_revision != revision {
                Text("Rules have changed since this check. Check the folder again.").font(.callout).foregroundStyle(.orange)
            }
            if let source = model.projectInspectionSource {
                Text("Rules · " + (model.beacons.first(where: { $0.id == source })?.name ?? "Source unavailable")).font(.caption).foregroundStyle(.secondary)
            }
            Text(URL(fileURLWithPath: result.root).lastPathComponent).font(.headline)
            Text("\(result.files) files inspected · \(result.unchecked) unchecked · \(result.excluded) folders excluded").font(.callout).foregroundStyle(.secondary)
            if let date = ThreatPublication.date(result.finished_at) { Text(date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary) }
            if !result.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 5) { ForEach(result.warnings, id: \.self) { Text($0) } }.font(.callout).foregroundStyle(.orange)
            }
            ForEach(Array(result.findings.enumerated()), id: \.offset) { _, finding in
                VStack(alignment: .leading, spacing: 8) {
                    Label(finding.title, systemImage: finding.kind == "indicator" ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                        .font(.headline).foregroundStyle(finding.kind == "indicator" ? Color.red : .orange)
                    Text(finding.path + (finding.line.map { ":\($0)" } ?? "")).font(.callout.monospaced()).textSelection(.enabled)
                    Text(finding.reason).foregroundStyle(.secondary)
                    Text(finding.advice).font(.callout)
                    DisclosureGroup("Technical details") {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Rule: " + finding.rule_id).font(.caption.monospaced())
                            Text(finding.kind == "indicator" ? "Published fingerprint match; execution is not established." : "Heuristic match; legitimate projects can also match.").font(.caption)
                            ForEach(finding.references, id: \.self) { value in
                                if let url = URL(string: value), url.scheme == "https", url.user == nil { Link("Rule source · " + (url.host ?? ""), destination: url).wardPointer() }
                            }
                        }.padding(.top, 6)
                    }
                }.padding(16).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 14)
            }
            Text("No matches does not prove a folder is safe. A suspicious file does not prove it was executed.").font(.caption).foregroundStyle(.secondary)
            DisclosureGroup("Inspection record") {
                VStack(alignment: .leading, spacing: 6) {
                    Text(result.root).textSelection(.enabled)
                    Text("Policy revision \(result.policy_revision) · database \(result.publication_revision)")
                }.font(.caption.monospaced()).padding(.top, 6)
            }
        }.padding(20).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 18)
    }
}
