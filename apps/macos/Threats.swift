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
    @AppStorage("ward.threats.relevantOnly") private var relevantOnly = false
    @State private var deviceID = ""
    @State private var search = ""
    @State private var expanded: Set<String> = []
    private var devices: [Device] {
        model.devices.filter { device in device.id == "local" || model.servers.contains(where: { $0.id == device.id }) }
    }
    private var selectedDevices: [Device] { deviceID.isEmpty ? devices : devices.filter { $0.id == deviceID } }
    private var articles: [ThreatArticle] {
        var result = model.threatPublication?.catalog?.items ?? []
        var seen = Set(result.map(\.id))
        // Report advisories remain visible even before a publisher supports the optional feed.
        // They are explicitly labelled as report evidence rather than news publications.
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
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 20) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Threats").font(.largeTitle.bold())
                        Text("Security advisories, their connection to your devices, and what is actually verified.")
                            .foregroundStyle(.secondary)
                        if let publication = model.threatPublication, publication.catalog != nil {
                            Text("\(publication.catalog?.items.count ?? 0) source advisories · Signed Beacon feed")
                                .font(.callout).foregroundStyle(.secondary)
                        }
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
                            Text(model.loadingThreats ? "Loading…" : "Refresh").font(.caption.weight(.semibold))
                        }
                    }.buttonStyle(.plain).disabled(model.loadingThreats || model.busy || model.checkingAppVersions)
                }.padding(24).frame(maxWidth: .infinity, alignment: .leading).wardBanner(tint: .indigo)

                if !model.threatFeedIssue.isEmpty {
                    Label(model.threatFeedIssue, systemImage: "info.circle").font(.callout).foregroundStyle(.secondary)
                } else if model.threatPublication?.catalog == nil {
                    Label("This Beacon does not yet publish the news feed. Below are advisories from your existing reports.", systemImage: "info.circle")
                        .font(.callout).foregroundStyle(.secondary)
                }
                if articles.count >= 400 { Text("Showing a bounded selection. Open device reports for all recorded findings.").font(.callout).foregroundStyle(.secondary) }
                if index.truncated { Text("Evidence display limit reached. Open device reports for the complete available evidence.").font(.callout).foregroundStyle(.orange) }
                Text("A match means the advisory appears in a device report. Exploitability and compromise have not been checked. No match does not establish safety.")
                    .font(.callout).foregroundStyle(.secondary)
                HStack(spacing: 12) {
                    Picker("Show", selection: $relevantOnly) {
                        Text("All advisories").tag(false)
                        Text("Related to devices").tag(true)
                    }.pickerStyle(.segmented).frame(maxWidth: 350)
                    Spacer()
                    Picker("Devices", selection: $deviceID) {
                        Text("All devices").tag("")
                        ForEach(devices) { Text($0.name).tag($0.id) }
                    }.frame(maxWidth: 280)
                }
                TextField("Search threats", text: $search).textFieldStyle(.roundedBorder)
                if filtered.isEmpty {
                    ContentUnavailableView("No advisories in this view", systemImage: "newspaper",
                                           description: Text("Try all advisories or refresh your reports. This does not mean all devices are safe."))
                }
                LazyVStack(alignment: .leading, spacing: 12) {
                    ForEach(filtered) { item in articleCard(item, observations: index.observations(for: item)) }
                }
            }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
        }
        .task(id: model.activeFeed) { await model.refreshThreats() }
        .onChange(of: model.busy) { _, busy in
            if !busy { Task { await model.refreshThreats() } }
        }
    }
    private func articleCard(_ item: ThreatArticle, observations: [ThreatAssessment]) -> some View {
        let fromFeed = model.threatPublication?.catalog?.items.contains(where: { $0.id == item.id }) == true
        return VStack(alignment: .leading, spacing: 10) {
            Button {
                if expanded.contains(item.id) { expanded.remove(item.id) } else { expanded.insert(item.id) }
            } label: {
                HStack(alignment: .top, spacing: 16) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(item.summary?.isEmpty == false ? item.summary! : item.idValue).font(.headline).multilineTextAlignment(.leading).lineLimit(3)
                        Text((item.source.isEmpty ? "Report" : item.source) + " · " + item.idValue + (fromFeed ? " · Beacon advisory" : " · From device reports"))
                            .font(.callout).foregroundStyle(.secondary)
                        if let modified = item.modified, let date = ThreatPublication.date(modified) {
                            Text("Source updated · " + date.formatted(date: .abbreviated, time: .shortened))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 6) {
                        Text(observations.isEmpty ? "Relevance unknown" : "Review recommended").font(.callout.weight(.semibold))
                            .foregroundStyle(observations.isEmpty ? Color.secondary : .orange)
                        if item.known_exploited == true { Text("Known attacks reported").font(.caption).foregroundStyle(.orange) }
                    }
                    Image(systemName: expanded.contains(item.id) ? "chevron.down" : "chevron.right").foregroundStyle(.secondary)
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            if !observations.isEmpty {
                let names = Set(observations.compactMap { observation in devices.first(where: { $0.id == observation.deviceID })?.name }).sorted()
                Text("In reports: " + names.joined(separator: ", ")).font(.callout).foregroundStyle(.secondary)
            }
            if expanded.contains(item.id) {
                Divider()
                Text("Configuration / reachability: not checked. Compromise diagnostics: not available for this advisory yet.")
                    .font(.callout).foregroundStyle(.secondary)
                ForEach(Array(observations.prefix(12).enumerated()), id: \.offset) { _, observation in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(observation.component + " " + observation.installedVersion).font(.callout.weight(.semibold))
                        Text(observation.origin).font(.caption).foregroundStyle(.secondary)
                        Text(observation.versionMatches ? "Installed version matches a rule; runtime conditions remain unknown." : "Potential match; version or vendor conditions need review.")
                            .font(.callout)
                        Text(observation.reason).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                        Text("Report: " + observation.reportTime).font(.caption).foregroundStyle(.secondary)
                        Button("Open device report") { openDevice(observation.deviceID == "local" ? "local:findings" : observation.deviceID) }.wardGlassButton()
                    }.padding(12).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 12)
                }
                if observations.count > 12 { Text("Showing 12 matches. Open device reports for more.").font(.callout).foregroundStyle(.secondary) }
                if observations.isEmpty { Text("No matching evidence in the selected reports. Product coverage or report freshness may be incomplete.").font(.callout).foregroundStyle(.secondary) }
                ForEach(Array((item.references ?? []).prefix(3).enumerated()), id: \.offset) { _, value in
                    if let url = URL(string: value), url.scheme == "https", url.user == nil {
                        Link("Source: " + (url.host ?? item.source), destination: url)
                    }
                }
            }
        }.padding(16).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 16)
    }
}
