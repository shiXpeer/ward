import SwiftUI

// Versioned source facts. These contain no commands, host identities or executable recipes.
struct ThreatPublication: Decodable {
    let revision: Int64
    let created_at, expires_at: String
    let catalog: ThreatCatalog?
    var expiry: Date? { Self.date(expires_at) }
    static func date(_ value: String) -> Date? {
        (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(value)) ??
        (try? Date.ISO8601FormatStyle().parse(value))
    }
}
struct ThreatCatalog: Decodable {
    let version: Int
    let scope: String
    let items: [ThreatArticle]
}
struct ThreatArticle: Decodable, Identifiable {
    let source, idValue: String
    let aliases: [String]?
    let summary, severity, modified: String?
    let known_exploited: Bool?
    let references: [String]?
    var id: String { source + "\u{1f}" + idValue }
    var identities: Set<String> { Set([idValue] + (aliases ?? [])) }
    enum CodingKeys: String, CodingKey {
        case source, idValue = "id", aliases, summary, severity, modified, known_exploited, references
    }
}

// Applicability, exposure and compromise are separate axes, not severity labels.
// v1 does not invent observations for legacy version-only reports.
struct ThreatAssessment {
    enum Observation: String { case present, absent, unknown, failed, unsupported }
    let deviceID, source, advisoryID, component, origin: String
    let installedVersion, reportTime, reason: String
    let versionMatches: Bool
    let applicability: Observation
    let exposure: Observation
    let compromise: Observation

    static func matches(_ article: ThreatArticle, finding: Report.Finding) -> Bool {
        // Exact source IDs or explicit aliases only; no guessed product/name matches.
        guard ["affected", "review"].contains(finding.status) else { return false }
        if article.source == finding.source && article.idValue == finding.id { return true }
        let findingIDs = Set([finding.id] + (finding.aliases ?? []))
        // Cross-source joins require a CVE identity, not coincidentally equal vendor IDs.
        return !article.identities.intersection(findingIDs).filter {
            $0.range(of: "^CVE-[0-9]{4}-[0-9]{4,}$", options: .regularExpression) != nil
        }.isEmpty
    }
    static func observations(for article: ThreatArticle, devices: [Device]) -> [ThreatAssessment] {
        devices.flatMap { device in
            device.report.findings.filter { matches(article, finding: $0) }.map {
                ThreatAssessment(deviceID: device.id, source: $0.source ?? "", advisoryID: $0.id,
                                 component: $0.component, origin: $0.origin ?? "",
                                 installedVersion: $0.installed_version, reportTime: device.report.generated_at,
                                 reason: $0.reason, versionMatches: $0.status == "affected",
                                 applicability: .unknown, exposure: .unknown, compromise: .unsupported)
            }
        }
    }
}

struct ThreatEvidenceIndex {
    private var entries: [String: [ThreatAssessment]] = [:]
    private(set) var truncated = false
    init(devices: [Device]) {
        var count = 0
        for device in devices {
            for finding in device.report.findings where ["affected", "review"].contains(finding.status) {
                guard count < 50_000 else { truncated = true; return }
                count += 1
                let observation = ThreatAssessment(deviceID: device.id, source: finding.source ?? "", advisoryID: finding.id,
                    component: finding.component, origin: finding.origin ?? "", installedVersion: finding.installed_version,
                    reportTime: device.report.generated_at, reason: finding.reason, versionMatches: finding.status == "affected",
                    applicability: .unknown, exposure: .unknown, compromise: .unsupported)
                let cves = Set([finding.id] + (finding.aliases ?? [])).filter { Self.isCVE($0) }
                let keys = ["source:" + (finding.source ?? "") + "\u{1f}" + finding.id] + cves.map { "cve:" + $0 }
                for key in keys { entries[key, default: []].append(observation) }
            }
        }
    }
    private static func isCVE(_ value: String) -> Bool {
        value.range(of: "^CVE-[0-9]{4}-[0-9]{4,}$", options: .regularExpression) != nil
    }
    func observations(for item: ThreatArticle) -> [ThreatAssessment] {
        let keys = ["source:" + item.source + "\u{1f}" + item.idValue] + item.identities.filter { Self.isCVE($0) }.sorted().map { "cve:" + $0 }
        var seen = Set<[String]>()
        var result: [ThreatAssessment] = []
        for key in keys {
            for observation in entries[key] ?? [] {
                let identity = [observation.deviceID, observation.source, observation.advisoryID,
                                observation.origin, observation.component, observation.installedVersion]
                if seen.insert(identity).inserted { result.append(observation) }
            }
        }
        return result
    }
}

struct ThreatsPage: View {
    @ObservedObject var model: WardModel
    let openDevice: (String) -> Void
    @AppStorage("ward.threats.relevantOnly") private var relevantOnly = true
    @AppStorage("ward.threats.includeOlderFindings") private var includeOlderFindings = false
    @State private var deviceID = ""
    @State private var search = ""
    @State private var expanded: Set<String> = []
    private var devices: [Device] {
        model.devices.filter { device in device.id == "local" || model.servers.contains(where: { $0.id == device.id }) }
    }
    private var selectedDevices: [Device] { deviceID.isEmpty ? devices : devices.filter { $0.id == deviceID } }
    private var localTarget: Bool { deviceID.isEmpty || deviceID == "local" }
    private var articles: [ThreatArticle] {
        var result = model.threatPublication?.catalog?.items ?? []
        if model.threatPublication?.catalog != nil && !includeOlderFindings { return result }
        var seen = Set(result.map(\.id))
        for device in selectedDevices {
            for finding in device.report.findings where ["affected", "review"].contains(finding.status) {
                let item = ThreatArticle(source: finding.source ?? "", idValue: finding.id, aliases: finding.aliases,
                    summary: finding.summary, severity: finding.severity, modified: nil,
                    known_exploited: finding.known_exploited, references: finding.references)
                if seen.insert(item.id).inserted { result.append(item) }
                if result.count >= 400 { return result }
            }
        }
        return result
    }
    var body: some View {
        let index = ThreatEvidenceIndex(devices: selectedDevices)
        let filtered = articles.filter { item in
            (!relevantOnly || !index.observations(for: item).isEmpty) &&
            (search.isEmpty || [item.idValue, item.summary ?? "", item.source].joined(separator: " ").localizedCaseInsensitiveContains(search))
        }
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 20) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Threats").font(.largeTitle.bold())
                        Text("Security news that may affect your devices.").foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button {
                        Task {
                            await model.localScan(update: true, updateOnly: true, followUp: false)
                            await model.refreshThreats()
                        }
                    } label: {
                        VStack(spacing: 6) {
                            Image(systemName: "arrow.clockwise").font(.system(size: 28, weight: .medium))
                                .frame(width: 64, height: 64).background(.indigo.opacity(0.18), in: RoundedRectangle(cornerRadius: 18))
                            Text("Refresh").font(.caption.weight(.semibold))
                        }
                    }.buttonStyle(.plain).disabled(model.loadingThreats || model.busy || model.checkingAppVersions)
                }.padding(24).frame(maxWidth: .infinity, alignment: .leading).wardBanner(tint: .indigo)
                HStack(spacing: 12) {
                    TextField("Search news", text: $search).textFieldStyle(.roundedBorder)
                    Menu {
                        Picker("News", selection: $relevantOnly) {
                            Text("Related to my devices").tag(true)
                            Text("All news").tag(false)
                        }
                        Toggle("Include older findings", isOn: $includeOlderFindings)
                        Picker("Device", selection: $deviceID) {
                            Text("All my devices").tag("")
                            ForEach(devices) { Text($0.name).tag($0.id) }
                        }
                    } label: { Label("Filter", systemImage: "line.3.horizontal.decrease") }
                    .menuStyle(.borderlessButton).fixedSize()
                }
                if !model.threatFeedIssue.isEmpty {
                    Label("News could not be refreshed. Your saved reports are still available.", systemImage: "info.circle")
                        .font(.callout).foregroundStyle(.secondary)
                }
                if !model.diagnosticIssue.isEmpty {
                    Label(model.diagnosticIssue, systemImage: "exclamationmark.circle").font(.callout).foregroundStyle(.orange)
                }
                if filtered.isEmpty {
                    ContentUnavailableView("No related news to show", systemImage: "newspaper",
                        description: Text("Try All news in Filter. Missing news does not mean every risk has been checked."))
                }
                LazyVStack(alignment: .leading, spacing: 12) {
                    ForEach(filtered) { item in articleCard(item, observations: index.observations(for: item)) }
                }
                if index.truncated || articles.count >= 400 {
                    Text("Showing selected news. Full findings are in device reports.").font(.callout).foregroundStyle(.secondary)
                }
            }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
        }
        .task(id: model.activeFeed) { await model.refreshThreats() }
        .onChange(of: model.busy) { _, busy in if !busy { Task { await model.refreshThreats() } } }
    }
    private func history(for item: ThreatArticle) -> [ThreatDiagnosticResult] {
        let saved = localTarget ? model.diagnosticResults : (selectedDevices.first?.report.diagnostics ?? [])
        return saved.filter { $0.source == item.source && $0.advisory_id == item.idValue }
    }
    private func headline(_ item: ThreatArticle, _ observations: [ThreatAssessment]) -> String {
        if let component = observations.first?.component { return "Security issue reported in " + component }
        if let summary = item.summary, !summary.isEmpty {
            let first = summary.replacingOccurrences(of: "\n", with: " ").components(separatedBy: ". ").first ?? summary
            return String(first.replacingOccurrences(of: "`", with: "").prefix(110))
        }
        return "A new security advisory"
    }
    private func toggle(_ id: String) {
        if expanded.contains(id) { expanded.remove(id) } else { expanded.insert(id) }
    }
    private func articleCard(_ item: ThreatArticle, observations: [ThreatAssessment]) -> some View {
        let history = history(for: item)
        let result = history.first
        let targetReport = devices.first(where: { $0.id == (localTarget ? "local" : deviceID) })?.report
        let current = result?.isCurrent(publication: model.threatPublication, report: targetReport) == true
        let failed = result?.status == "failed"
        let checking = model.checkingThreatID == item.id
        let names = Set(observations.compactMap { observation in devices.first(where: { $0.id == observation.deviceID })?.name }).sorted()
        let title = checking ? "Checking…" : (failed ? "Check did not finish" : (current ? result!.title : (result == nil ? "Not checked yet" : "Check again")))
        return VStack(alignment: .leading, spacing: 12) {
            Button { toggle(item.id) } label: {
                HStack(alignment: .top, spacing: 14) {
                    Image(systemName: "shield.lefthalf.filled").font(.title2).foregroundStyle(.indigo)
                    VStack(alignment: .leading, spacing: 6) {
                        Text(headline(item, observations)).font(.headline).multilineTextAlignment(.leading).lineLimit(2)
                        Text(result != nil ? ((current || failed ? "" : "Last check: ") + result!.plainSummary) : (names.isEmpty ? "Check whether this issue affects your Mac." : "May affect " + names.joined(separator: ", ") + "."))
                            .font(.callout).foregroundStyle(.secondary).multilineTextAlignment(.leading).lineLimit(2)
                    }
                    Spacer(minLength: 12)
                    Text(title).font(.callout.weight(.semibold)).foregroundStyle(failed ? Color.orange : Color.secondary)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            HStack(spacing: 12) {
                if localTarget {
                    Button {
                        Task { await model.checkThreat(item) }
                    } label: {
                        HStack(spacing: 8) {
                            if checking { ProgressView().controlSize(.small) }
                            Text(checking ? "Checking…" : (result == nil ? "Check this Mac" : "Check again"))
                        }.frame(minWidth: 130)
                    }.wardGlassButton(prominent: true)
                        .disabled(model.busy || model.checkingAppVersions || model.loadingThreats)
                } else {
                    Button("Open server report") { openDevice(deviceID) }.wardGlassButton(prominent: true)
                }
                if checking {
                    Button("Cancel", role: .destructive) { model.cancelThreatCheck() }.wardGlassButton()
                } else {
                    Button { toggle(item.id) } label: {
                        Label("Details", systemImage: expanded.contains(item.id) ? "chevron.up" : "chevron.down")
                    }.buttonStyle(.plain)
                }
                Spacer()
                if let finished = result?.finished {
                    Text(finished, format: .dateTime.day().month().hour().minute()).font(.caption).foregroundStyle(.secondary)
                }
            }
            if expanded.contains(item.id) {
                Divider()
                Text(item.idValue + " · " + item.source).font(.callout.weight(.semibold)).textSelection(.enabled)
                if let summary = item.summary { Text(summary).font(.callout).foregroundStyle(.secondary).textSelection(.enabled) }
                if result != nil && !current { Text("Saved result may be outdated. Run a new check.").font(.callout).foregroundStyle(.orange) }
                if !localTarget { Text("Checks run on the server itself. This view shows its saved reports; Ward does not execute remote commands.").font(.callout).foregroundStyle(.secondary) }
                if let result {
                    if let recipe = result.recipe_id { Text("Rule: " + recipe + " · revision " + String(result.recipe_revision ?? 0)).font(.caption).foregroundStyle(.secondary) }
                    Text(result.recipe_id == nil ? "Scope: fresh installed-version check. Operating conditions and attack indicators were not checked." : "Scope: installed versions and the signed recipe's listed conditions. Attack indicators were not checked.")
                        .font(.callout).foregroundStyle(.secondary)
                    ForEach(Array(result.evidence.enumerated()), id: \.offset) { _, evidence in
                        Text(evidence.check_id + " · " + evidence.status + " — " + evidence.detail)
                            .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
                if let components = result?.components {
                    ForEach(Array(components.prefix(12).enumerated()), id: \.offset) { _, component in
                        Text(component.component + " " + component.version + " · " + component.origin)
                            .font(.callout).foregroundStyle(.secondary)
                    }
                } else if result == nil {
                    ForEach(Array(observations.prefix(8).enumerated()), id: \.offset) { _, observation in
                        Text(observation.component + " " + observation.installedVersion + " · " + observation.origin)
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
                if localTarget { Button("Open full report") { openDevice("local:findings") }.wardGlassButton() }
                if history.count > 1 {
                    Text("Previous checks").font(.callout.weight(.semibold))
                    ForEach(Array(history.dropFirst().prefix(3).enumerated()), id: \.offset) { _, previous in
                        Text(previous.finished_at + " · " + previous.title).font(.caption).foregroundStyle(.secondary)
                    }
                }
                ForEach(Array((item.references ?? []).prefix(3).enumerated()), id: \.offset) { _, value in
                    if let url = URL(string: value), url.scheme == "https", url.user == nil {
                        Link("Source: " + (url.host ?? item.source), destination: url)
                    }
                }
            }
        }.padding(18).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 16)
    }
}
