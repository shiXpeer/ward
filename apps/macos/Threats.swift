import SwiftUI

// Versioned news and source facts. Manual commands are display/copy only, never executable policy.
struct ThreatPublication: Decodable {
    let revision: Int64
    let created_at, expires_at: String
    let catalog: ThreatCatalog?
    let diagnostics: NewsDiagnosticPolicy?
    func supportsCheck(_ item: ThreatArticle, platform: String = "darwin", now: Date = Date()) -> Bool {
        guard expiry.map({ $0 > now }) == true, let diagnostics, diagnostics.version == 1 else { return false }
        return diagnostics.recipes.filter {
            $0.source == item.source && $0.advisory_ids.contains(item.idValue) && $0.platforms.contains(platform)
        }.count == 1
    }
    var expiry: Date? { Self.date(expires_at) }
    static func date(_ value: String) -> Date? {
        (try? Date.ISO8601FormatStyle(includingFractionalSeconds: true).parse(value)) ??
        (try? Date.ISO8601FormatStyle().parse(value))
    }
}
struct NewsDiagnosticPolicy: Decodable {
    let version: Int
    let recipes: [Recipe]
    struct Recipe: Decodable { let source: String; let advisory_ids, platforms: [String] }
}

struct ThreatCatalog: Decodable {
    let version: Int
    let scope: String
    let items: [ThreatArticle]
}
struct ThreatArticle: Decodable, Identifiable {
    let source, idValue: String
    var headline, dek, kind, publisher, published, advice: String?
    var subjects: [Subject]?
    var manual_checks: [ManualCheck]?
    struct Subject: Decodable { let kind, value: String }
    struct ManualCheck: Decodable { let label, command: String }
    var categoryTitle: String {
        switch kind { case "attack": return "Attack"; case "breach": return "Data breach"; case "vulnerability": return "Security update"; case "research": return "Research"; default: return "News" }
    }
    func related(to report: Report) -> Bool {
        (subjects ?? []).contains { subject in
            switch subject.kind {
            case "application_id": return report.inventory.applications.contains { $0.identifier == subject.value }
            case "application_prefix": return subject.value.hasSuffix(".") && report.inventory.applications.contains { $0.identifier.hasPrefix(subject.value) }
            case "package": return report.inventory.packages.contains { $0.name == subject.value }
            case "os": return report.inventory.host.os == subject.value || (report.inventory.containers ?? []).contains { $0.os == subject.value }
            case "distribution": return report.inventory.host.release?["ID"] == subject.value || (report.inventory.containers ?? []).contains { $0.release?["ID"] == subject.value }
            default: return false
            }
        }
    }
    let aliases: [String]?
    let summary, severity, modified: String?
    let known_exploited: Bool?
    let references: [String]?
    var id: String { source + "\u{1f}" + idValue }
    var identities: Set<String> { Set([idValue] + (aliases ?? [])) }
    enum CodingKeys: String, CodingKey {
        case source, idValue = "id", aliases, summary, severity, modified, known_exploited, references
        case headline, dek, kind, publisher, published, advice, subjects, manual_checks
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
    @State private var filter = "all"
    @State private var copiedCommand = ""
    @State private var search = ""
    @State private var reading: ThreatArticle?
    private var devices: [Device] {
        model.devices.filter { device in device.id == "local" || model.servers.contains(where: { $0.id == device.id }) }
    }
    // Raw CVE records remain in Findings, not in the editorial news feed.
    private var articles: [ThreatArticle] { (model.threatPublication?.catalog?.items ?? []).filter { $0.headline?.isEmpty == false } }
    private func related(_ item: ThreatArticle, index: ThreatEvidenceIndex) -> Bool {
        !index.observations(for: item).isEmpty || devices.contains { item.related(to: $0.report) }
    }
    private func clean(_ text: String) -> String {
        text.replacingOccurrences(of: "`", with: "").split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
    }
    private func headline(_ item: ThreatArticle) -> String { item.headline ?? "Security news" }
    private func excerpt(_ item: ThreatArticle) -> String { item.dek ?? "" }
    private func tint(_ item: ThreatArticle) -> Color {
        switch item.kind { case "attack": return .orange; case "breach": return .pink; case "vulnerability": return .indigo; default: return .teal }
    }
    private func result(_ item: ThreatArticle) -> ThreatDiagnosticResult? {
        model.diagnosticResults.first { $0.source == item.source && $0.advisory_id == item.idValue }
    }
    var body: some View {
        let index = ThreatEvidenceIndex(devices: devices)
        let filtered = articles.filter { item in
            (filter != "related" || related(item, index: index)) &&
            (filter != "checkable" || model.threatPublication?.supportsCheck(item) == true) &&
            (search.isEmpty || [item.headline ?? "", item.dek ?? "", item.idValue, item.summary ?? "", item.publisher ?? item.source].joined(separator: " ").localizedCaseInsensitiveContains(search))
        }
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                HStack(spacing: 20) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Security news").font(.largeTitle.bold())
                        Text("Attacks, data breaches and security updates. Stories related to your devices are highlighted.").foregroundStyle(.secondary)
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
                HStack(spacing: 14) {
                    TextField("Search news", text: $search).textFieldStyle(.roundedBorder)
                }
                HStack(spacing: 10) {
                    newsFilter("All news", value: "all")
                    newsFilter("For my devices", value: "related")
                    newsFilter("Ready to check", value: "checkable", count: articles.filter { model.threatPublication?.supportsCheck($0) == true }.count)
                    Spacer()
                }
                if !model.threatFeedIssue.isEmpty {
                    Label("News could not be refreshed. Try again shortly.", systemImage: "info.circle")
                        .font(.callout).foregroundStyle(.secondary)
                }
                if filtered.isEmpty {
                    ContentUnavailableView("No stories to show", systemImage: "newspaper",
                        description: Text(filter == "checkable" ? "No supported checks in the current feed. Other stories are still available in All news." : "Try All news, refresh the feed or change the search."))
                }
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 340), spacing: 18, alignment: .top)], alignment: .leading, spacing: 18) {
                    ForEach(filtered) { item in newsCard(item, related: related(item, index: index)) }
                }
            }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
        }
        .task(id: model.activeFeed) { await model.refreshThreats() }
        .onChange(of: model.busy) { _, busy in if !busy { Task { await model.refreshThreats() } } }
        .sheet(item: $reading) { item in story(item, observations: index.observations(for: item)) }
    }
    private func newsFilter(_ title: String, value: String, count: Int? = nil) -> some View {
        Button { filter = value } label: {
            HStack(spacing: 6) {
                if value == "checkable" { Image(systemName: "checkmark.shield") }
                Text(title)
                if let count { Text(count.formatted()).foregroundStyle(.secondary) }
            }.font(.callout.weight(.semibold)).padding(.horizontal, 14).padding(.vertical, 8)
                .background(filter == value ? Color.indigo.opacity(0.55) : Color.primary.opacity(0.08), in: Capsule())
        }.buttonStyle(.plain)
    }
    private func cover(_ item: ThreatArticle, related: Bool) -> some View {
        LinearGradient(colors: [tint(item).opacity(0.55), .purple.opacity(0.15)], startPoint: .topLeading, endPoint: .bottomTrailing)
            .frame(height: 88)
            .overlay {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(item.categoryTitle.uppercased()).font(.caption.weight(.bold)).tracking(1)
                        if related { Label("Related to your devices", systemImage: "sparkle").font(.caption) }
                    }
                    Spacer()
                    Image(systemName: item.kind == "attack" ? "bolt.shield" : item.kind == "breach" ? "lock.open" : item.kind == "vulnerability" ? "shield.lefthalf.filled" : "newspaper")
                        .font(.system(size: 32, weight: .light)).foregroundStyle(.white.opacity(0.65))
                }.padding(18).foregroundStyle(.white.opacity(0.9))
            }
    }
    private func byline(_ item: ThreatArticle) -> some View {
        HStack(spacing: 8) {
            Text(item.publisher ?? item.source).font(.caption.weight(.semibold))
            Spacer()
            if let published = item.published ?? item.modified, let date = ThreatPublication.date(published) {
                Text(date.formatted(date: .abbreviated, time: .omitted)).font(.caption)
            }
        }.foregroundStyle(.secondary)
    }
    private func newsCard(_ item: ThreatArticle, related: Bool) -> some View {
        let canCheck = model.threatPublication?.supportsCheck(item) == true
        return VStack(alignment: .leading, spacing: 0) {
            Button { reading = item } label: { cover(item, related: related) }.buttonStyle(.plain)
            VStack(alignment: .leading, spacing: 12) {
                byline(item)
                Button { reading = item } label: {
                    Text(headline(item)).font(.title3.weight(.semibold)).multilineTextAlignment(.leading)
                        .lineLimit(3).frame(maxWidth: .infinity, minHeight: 78, maxHeight: 78, alignment: .topLeading)
                        .contentShape(Rectangle())
                }.buttonStyle(.plain)
                Text(excerpt(item)).font(.callout).foregroundStyle(.secondary).lineLimit(3)
                    .frame(maxWidth: .infinity, minHeight: 60, maxHeight: 60, alignment: .topLeading)
                HStack(spacing: 10) {
                    Button { reading = item } label: { Label("Read story", systemImage: "arrow.right") }.buttonStyle(.plain).foregroundStyle(.indigo)
                    Spacer()
                    if canCheck {
                        Button { reading = item; Task { await model.checkThreat(item) } } label: {
                            Label("Check this Mac", systemImage: "checkmark.shield")
                        }.wardGlassButton().disabled(model.busy || model.checkingAppVersions || model.loadingThreats)
                    }
                }.frame(height: 30)
            }.padding(18)
        }.background(.quaternary, in: RoundedRectangle(cornerRadius: 20))
            .clipShape(RoundedRectangle(cornerRadius: 20))
            .overlay { RoundedRectangle(cornerRadius: 20).strokeBorder(related ? tint(item).opacity(0.35) : Color.primary.opacity(0.09)) }
    }
    private func story(_ item: ThreatArticle, observations: [ThreatAssessment]) -> some View {
        let canCheck = model.threatPublication?.supportsCheck(item) == true
        let checking = model.checkingThreatID == item.id
        let saved = result(item)
        return VStack(alignment: .leading, spacing: 18) {
            HStack {
                Text("Security news").font(.headline).foregroundStyle(.secondary)
                Spacer()
                Button("Done") { reading = nil }.wardGlassButton().keyboardShortcut(.cancelAction)
            }
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    byline(item)
                    Text(headline(item)).font(.title2.weight(.semibold)).textSelection(.enabled)
                    Text(clean(item.summary ?? "Description not supplied by this source."))
                        .font(.body).lineSpacing(5).textSelection(.enabled)
                    if !observations.isEmpty || devices.contains(where: { item.related(to: $0.report) }) {
                        Label("Your reports mention related software. This does not confirm that your device is affected.", systemImage: "sparkle")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    if let advice = item.advice, !advice.isEmpty {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("What to do").font(.headline)
                            Text(advice).font(.body).textSelection(.enabled)
                        }
                    }
                    if let checks = item.manual_checks, !checks.isEmpty {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Manual checks").font(.headline)
                            ForEach(Array(checks.enumerated()), id: \.offset) { _, check in
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack {
                                        Text(check.label).font(.callout.weight(.medium))
                                        Spacer()
                                        Button(copiedCommand == check.command ? "Copied" : "Copy") {
                                            NSPasteboard.general.clearContents()
                                            NSPasteboard.general.setString(check.command, forType: .string)
                                            copiedCommand = check.command
                                        }.wardGlassButton()
                                    }
                                    Text(check.command).font(.callout.monospaced()).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                                }.padding(12).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 12)
                            }
                        }
                    }
                    ForEach(Array((item.references ?? []).prefix(3).enumerated()), id: \.offset) { _, value in
                        if let url = URL(string: value), url.scheme == "https", url.user == nil {
                            Link("Read source · " + (url.host ?? item.source), destination: url)
                        }
                    }
                    if canCheck {
                        Divider()
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Check this issue on your Mac").font(.headline)
                            if let saved {
                                Text(saved.title).font(.callout.weight(.semibold))
                                if !saved.isCurrent(publication: model.threatPublication, report: devices.first(where: { $0.id == "local" })?.report) {
                                    Text("Earlier result — check again to refresh it.").font(.caption).foregroundStyle(.secondary)
                                }
                                Text(saved.plainSummary).font(.callout).foregroundStyle(.secondary)
                                if let date = saved.finished { Text("Last checked " + date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary) }
                            } else {
                                Text("A read-only check is available for this story.").font(.callout).foregroundStyle(.secondary)
                            }
                            HStack {
                                Button { Task { await model.checkThreat(item) } } label: {
                                    HStack { if checking { ProgressView().controlSize(.small) }; Text(checking ? "Checking…" : (saved == nil ? "Check this Mac" : "Check again")) }
                                }.wardGlassButton(prominent: true).disabled(model.busy || model.checkingAppVersions || model.loadingThreats)
                                if checking { Button("Cancel", role: .destructive) { model.cancelThreatCheck() }.wardGlassButton() }
                            }
                            if !model.diagnosticIssue.isEmpty { Text(model.diagnosticIssue).font(.callout).foregroundStyle(.orange) }
                            if let saved {
                                DisclosureGroup("Check details") {
                                    VStack(alignment: .leading, spacing: 8) {
                                        Text(item.idValue).font(.caption.monospaced())
                                        ForEach(Array(saved.evidence.enumerated()), id: \.offset) { _, evidence in
                                            Text(evidence.check_id + " · " + evidence.status + " — " + evidence.detail).font(.callout).foregroundStyle(.secondary)
                                        }
                                        Text("Only the listed conditions were checked. This is not a full compromise investigation.")
                                            .font(.callout).foregroundStyle(.secondary)
                                    }.padding(.top, 8).textSelection(.enabled)
                                }
                            }
                        }.padding(16).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 16)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).padding(.trailing, 10)
            }
        }.padding(24).frame(width: min(720, (NSScreen.main?.visibleFrame.width ?? 1000) - 80),
                            height: min(650, (NSScreen.main?.visibleFrame.height ?? 900) - 100))
    }
}
