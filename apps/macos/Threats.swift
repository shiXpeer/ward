import SwiftUI
import CryptoKit
import ImageIO

// Versioned news and source facts. Manual commands are display/copy only, never executable policy.
struct ThreatPublication: Decodable {
    let revision: Int64
    let created_at, expires_at: String
    let catalog: ThreatCatalog?
    let diagnostics: NewsDiagnosticPolicy?
    func recipe(_ item: ThreatArticle, platform: String = "darwin", now: Date = Date()) -> NewsDiagnosticPolicy.Recipe? {
        guard expiry.map({ $0 > now }) == true, let diagnostics, diagnostics.version == 1 else { return nil }
        let matches = diagnostics.recipes.filter { $0.source == item.source && $0.advisory_ids.contains(item.idValue) && $0.platforms.contains(platform) }
        return matches.count == 1 ? matches.first : nil
    }
    func supportsCheck(_ item: ThreatArticle, platform: String = "darwin", now: Date = Date()) -> Bool {
        recipe(item, platform: platform, now: now) != nil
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
    struct Recipe: Decodable {
        let source: String; let advisory_ids, platforms: [String]
        var summary: String?
        var checks: [Check]?
        struct Check: Decodable { let id, kind: String; var path: String? }
    }
}

struct ThreatCatalog: Decodable {
    let version: Int
    let scope: String
    let items: [ThreatArticle]
}
struct ThreatArticle: Decodable, Identifiable {
    let source, idValue: String
    var image: NewsImageDescriptor?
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
        case headline, dek, kind, publisher, published, advice, subjects, manual_checks, image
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
    @State private var readerCheck = false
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
    private func headline(_ item: ThreatArticle) -> String { item.headline ?? "Security news" }
    private func excerpt(_ item: ThreatArticle) -> String { item.dek ?? "" }
    private func tint(_ item: ThreatArticle) -> Color {
        switch item.kind { case "attack": return .orange; case "breach": return .pink; case "vulnerability": return .indigo; default: return .teal }
    }
    var body: some View {
        if let item = reading {
            NewsStoryView(model: model, item: item, related: related(item, index: ThreatEvidenceIndex(devices: devices)),
                          focusCheck: readerCheck, back: { reading = nil })
        } else { feed }
    }
    private var feed: some View {
        let index = ThreatEvidenceIndex(devices: devices)
        let filtered = articles.filter { item in
            (filter != "related" || related(item, index: index)) &&
            (filter != "checkable" || model.threatPublication?.supportsCheck(item) == true) &&
            (search.isEmpty || [item.headline ?? "", item.dek ?? "", item.idValue, item.summary ?? "", item.publisher ?? item.source].joined(separator: " ").localizedCaseInsensitiveContains(search))
        }
        return ScrollView {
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
            .frame(height: 154)
            .overlay { NewsImageView(image: item.image, beacon: model.beacons.first { $0.id == model.activeFeed }) }
            .overlay { if item.image != nil { LinearGradient(colors: [.clear, .black.opacity(0.7)], startPoint: .top, endPoint: .bottom) } }
            .clipped()
            .overlay {
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(item.categoryTitle.uppercased()).font(.caption.weight(.bold)).tracking(1)
                        if model.threatPublication?.supportsCheck(item) == true {
                            Label("Check available in Ward", systemImage: "checkmark.shield.fill")
                                .font(.caption.weight(.semibold)).padding(.horizontal, 10).padding(.vertical, 6)
                                .background(.indigo.opacity(0.9), in: Capsule())
                        }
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
            cover(item, related: related)
            VStack(alignment: .leading, spacing: 12) {
                byline(item)
                Text(headline(item)).font(.title3.weight(.semibold)).multilineTextAlignment(.leading)
                        .lineLimit(3).frame(maxWidth: .infinity, minHeight: 78, maxHeight: 78, alignment: .topLeading)
                        .contentShape(Rectangle())
                Text(excerpt(item)).font(.callout).foregroundStyle(.secondary).lineLimit(3)
                    .frame(maxWidth: .infinity, minHeight: 60, maxHeight: 60, alignment: .topLeading)
                HStack(spacing: 10) {
                    Button { readerCheck = false; reading = item } label: { Label("Read story", systemImage: "arrow.right") }.buttonStyle(.plain).foregroundStyle(.indigo)
                    Spacer()
                    if canCheck {
                        Button { readerCheck = true; reading = item } label: {
                            Label("Check this Mac", systemImage: "checkmark.shield")
                        }.wardGlassButton().disabled(model.busy || model.checkingAppVersions || model.loadingThreats)
                    }
                }.frame(height: 30)
            }.padding(18)
        }.background(.quaternary, in: RoundedRectangle(cornerRadius: 20))
            .clipShape(RoundedRectangle(cornerRadius: 20))
            .overlay { RoundedRectangle(cornerRadius: 20).strokeBorder(related ? tint(item).opacity(0.35) : Color.primary.opacity(0.09)) }
            .contentShape(RoundedRectangle(cornerRadius: 20))
            .onTapGesture { readerCheck = false; reading = item }
            .accessibilityAction(named: Text("Read story")) { readerCheck = false; reading = item }
            .wardPointer()
    }
}

struct NewsImageDescriptor: Decodable {
    let name, sha256, credit, source_url: String
}

@MainActor private enum NewsImages {
    static let cache: NSCache<NSString, NSImage> = {
        let cache = NSCache<NSString, NSImage>(); cache.countLimit = 32; return cache
    }()
    static func load(_ image: NewsImageDescriptor, beacon: Beacon?) async -> NSImage? {
        guard image.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              image.name == "news-" + image.sha256 + ".jpg", let beacon,
              let origin = try? Wire.origin(beacon.feed) else { return nil }
        if let cached = cache.object(forKey: image.sha256 as NSString) { return cached }
        do {
            let url = origin.appendingPathComponent("v1").appendingPathComponent(image.name)
            let data = try await fetch(url, digest: image.sha256)
            guard let decoded = NSImage(data: data) else { return nil }
            cache.setObject(decoded, forKey: image.sha256 as NSString)
            return decoded
        } catch { return nil }
    }
    nonisolated private static func fetch(_ url: URL, digest: String) async throws -> Data {
        let session = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (bytes, response) = try await session.bytes(for: URLRequest(url: url, timeoutInterval: 15))
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              http.mimeType == "image/jpeg" else { throw WardError("Image unavailable.") }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 512 * 1024 else { throw WardError("Image exceeds limit.") }
            data.append(byte)
        }
        guard SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == digest,
              let source = CGImageSourceCreateWithData(data as CFData, nil),
              let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = props[kCGImagePropertyPixelWidth] as? Int,
              let height = props[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0, width <= 1200, height <= 800 else { throw WardError("Image could not be verified.") }
        return data
    }
}

private struct NewsImageView: View {
    let image: NewsImageDescriptor?
    let beacon: Beacon?
    @State private var bitmap: NSImage?
    var body: some View {
        GeometryReader { proxy in
            if let bitmap {
                Image(nsImage: bitmap).resizable().scaledToFill()
                    .frame(width: proxy.size.width, height: proxy.size.height).clipped()
                    .accessibilityLabel("Article image · " + (image?.credit ?? ""))
            }
        }.task(id: (image?.sha256 ?? "") + (beacon?.feed ?? "")) {
            bitmap = nil
            if let image { bitmap = await NewsImages.load(image, beacon: beacon) }
        }
    }
}

private struct NewsStoryView: View {
    @ObservedObject var model: WardModel
    let item: ThreatArticle
    let related: Bool
    let focusCheck: Bool
    let back: () -> Void
    @State private var copied = ""
    private var canCheck: Bool { model.threatPublication?.supportsCheck(item) == true }
    private var color: Color { item.kind == "attack" ? .orange : item.kind == "breach" ? .pink : .indigo }
    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    Button(action: back) { Label("All news", systemImage: "arrow.left") }.buttonStyle(.plain).wardPointer()
                    Text(item.headline ?? "Security news").font(.system(size: 32, weight: .bold))
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                    if geometry.size.width > 1040 && canCheck {
                        HStack(alignment: .top, spacing: 32) {
                            storyContent(wide: true).frame(maxWidth: .infinity, alignment: .leading)
                            NewsCheckPanel(model: model, item: item).frame(width: 320)
                        }
                    } else {
                        if canCheck { NewsCheckPanel(model: model, item: item) }
                        storyContent(wide: false)
                    }
                }.frame(maxWidth: 1120, alignment: .leading).padding(28).frame(maxWidth: .infinity)
            }
        }
    }
    private func storyContent(wide: Bool) -> some View {
        VStack(alignment: .leading, spacing: 22) {
            if let dek = item.dek {
                Text(dek).font(.title3).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { metadata }
                VStack(alignment: .leading, spacing: 8) { metadata }
            }
            if item.image != nil {
                LinearGradient(colors: [color.opacity(0.35), .purple.opacity(0.15)], startPoint: .topLeading, endPoint: .bottomTrailing)
                    .frame(height: wide ? 230 : 260)
                    .overlay { NewsImageView(image: item.image, beacon: model.beacons.first { $0.id == model.activeFeed }) }
                    .clipShape(RoundedRectangle(cornerRadius: 18))
                Text("Image · " + (item.image?.credit ?? item.publisher ?? item.source)).font(.caption).foregroundStyle(.secondary).padding(.top, -14)
            }
            articleBody
        }
    }
    @ViewBuilder private var metadata: some View {
        Text(item.publisher ?? item.source).font(.callout.weight(.semibold)).foregroundStyle(.secondary)
        if let value = item.published, let date = ThreatPublication.date(value) {
            Text(date.formatted(date: .abbreviated, time: .omitted)).font(.callout).foregroundStyle(.secondary)
        }
        Text(item.categoryTitle).font(.caption.weight(.medium)).padding(.horizontal, 10).padding(.vertical, 5)
            .background(color.opacity(0.12), in: Capsule()).foregroundStyle(color)
    }
    private var articleBody: some View {
        VStack(alignment: .leading, spacing: 24) {
            if let summary = item.summary, summary != item.dek {
                Text(summary).font(.system(size: 17)).lineSpacing(6).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            if let advice = item.advice, !advice.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    Label("What you can do", systemImage: "lightbulb").font(.title3.weight(.semibold))
                    Text(advice).font(.body).lineSpacing(4).textSelection(.enabled)
                }.padding(20).frame(maxWidth: .infinity, alignment: .leading).background(color.opacity(0.09), in: RoundedRectangle(cornerRadius: 16))
            }
            if let checks = item.manual_checks, !checks.isEmpty {
                VStack(alignment: .leading, spacing: 16) {
                    Text("Check it yourself").font(.title3.weight(.semibold))
                    ForEach(Array(checks.enumerated()), id: \.offset) { _, check in
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text(check.label).font(.callout.weight(.medium))
                                Spacer()
                                Button(copied == check.command ? "Copied" : "Copy") {
                                    NSPasteboard.general.clearContents(); NSPasteboard.general.setString(check.command, forType: .string); copied = check.command
                                }.wardGlassButton().wardPointer()
                            }
                            Text(check.command).font(.callout.monospaced()).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        }.padding(14).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 12)
                    }
                }
            }
            Divider()
            VStack(alignment: .leading, spacing: 10) {
                Text("Reporting & sources").font(.headline)
                ForEach(Array((item.references ?? []).prefix(3).enumerated()), id: \.offset) { _, value in
                    if let url = URL(string: value), url.scheme == "https", url.user == nil {
                        Link(destination: url) {
                            Label("Read at " + (url.host ?? item.source), systemImage: "arrow.up.right")
                        }.wardPointer()
                    }
                }
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct NewsCheckPanel: View {
    @ObservedObject var model: WardModel
    let item: ThreatArticle
    private var checking: Bool { model.checkingThreatID == item.id }
    private var saved: ThreatDiagnosticResult? { model.diagnosticResults.first { $0.id == item.id } }
    private var current: Bool {
        saved?.isCurrent(publication: model.threatPublication, report: model.devices.first { $0.id == "local" }?.report) == true
    }
    private var plan: [(id: String, kind: String)] {
        [("inventory", "inventory"), ("versions", "version_matching")] + (model.threatPublication?.recipe(item)?.checks ?? []).map { ($0.id, $0.kind) }
    }
    private func state(_ id: String) -> String {
        if (checking || current), model.diagnosticRunID == item.id, let event = model.diagnosticSteps.first(where: { $0.id == id }) {
            if event.status == "running" && !checking { return "failed" }
            return event.status ?? "unknown"
        }
        if checking { return "pending" }
        if current, let saved {
            if id == "inventory" { return saved.status == "failed" && saved.evidence.isEmpty ? "failed" : "completed" }
            if let evidence = saved.evidence.first(where: { $0.check_id == id }) { return evidence.status }
            return "skipped"
        }
        if model.diagnosticRunID == item.id && !model.diagnosticIssue.isEmpty { return "skipped" }
        return "pending"
    }
    private func tint(_ status: String) -> Color {
        switch status { case "completed", "absent", "not_observed", "condition_not_observed": return .green
        case "conditions_observed", "failed": return .red
        case "pending", "skipped": return .secondary
        default: return .orange }
    }
    private func symbol(_ status: String) -> String {
        switch status { case "completed", "absent", "not_observed", "condition_not_observed": return "checkmark.circle.fill"
        case "conditions_observed", "failed": return "xmark.circle.fill"
        case "pending": return "circle"
        case "skipped": return "minus.circle"
        default: return "exclamationmark.circle.fill" }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Label("CHECK AVAILABLE IN WARD", systemImage: "checkmark.shield.fill")
                .font(.caption.weight(.bold)).tracking(0.6).foregroundStyle(.indigo)
            Text("Check this issue on your Mac").font(.title3.weight(.semibold))
            Text(checking ? "Checking this issue on your Mac…" : "See whether this issue applies here. Read-only; nothing is changed.").font(.callout).foregroundStyle(.secondary)
            if checking {
                Button("Cancel check", role: .destructive) { model.cancelThreatCheck() }.wardGlassButton().wardPointer()
            } else {
                Button { Task { await model.checkThreat(item) } } label: {
                    Label(saved == nil ? "Start check" : "Check again", systemImage: "play.fill")
                        .font(.body.weight(.semibold)).frame(maxWidth: .infinity).padding(.vertical, 12)
                        .foregroundStyle(.white).background(Color.indigo, in: RoundedRectangle(cornerRadius: 12))
                }.buttonStyle(.plain).wardPointer()
                    .disabled(model.busy || model.checkingAppVersions || model.loadingThreats)
            }
            Text(checking || (current && saved != nil) ? "Check activity" : "What Ward will do").font(.headline)
            VStack(alignment: .leading, spacing: 16) {
                ForEach(plan, id: \.id) { step in
                    let status = state(step.id)
                    HStack(alignment: .top, spacing: 10) {
                        if status == "running" { ProgressView().controlSize(.small).frame(width: 18, height: 18) }
                        else { Image(systemName: symbol(status)).foregroundStyle(tint(status)).frame(width: 18, height: 18) }
                        VStack(alignment: .leading, spacing: 4) {
                            Text(ThreatCheckEvent.title(step.kind)).font(.callout.weight(.medium))
                            if status != "pending" {
                                Text(status == "skipped" ? "Not needed or not run in this check" : ThreatCheckEvent.outcome(status)).font(.caption).foregroundStyle(tint(status))
                            }
                        }
                    }.frame(minHeight: 40, alignment: .top)
                }
            }
            if checking {
                ProgressView(value: Double(plan.filter { !["pending", "running"].contains(state($0.id)) }.count), total: Double(max(1, plan.count))).controlSize(.small)
            }
            if !checking, let saved {
                Divider()
                Label(saved.title, systemImage: current ? symbol(saved.status) : "clock.arrow.circlepath").font(.headline).foregroundStyle(current ? tint(saved.status) : .orange)
                Text(current ? saved.plainSummary : "Previous result. Run again for the current database and software.").font(.callout).foregroundStyle(.secondary)
                if let date = saved.finished { Text(date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary) }
            }
            if model.diagnosticRunID == item.id && !model.diagnosticIssue.isEmpty {
                Label(model.diagnosticIssue, systemImage: "exclamationmark.circle").font(.callout).foregroundStyle(.orange)
            }
            if let saved, !checking {
                DisclosureGroup("Technical details") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(Array(saved.evidence.enumerated()), id: \.offset) { _, evidence in
                            Text(ThreatCheckEvent.title(evidence.kind) + ": " + evidence.detail).font(.caption).textSelection(.enabled)
                        }
                        Text("Only the listed conditions were checked. This does not investigate past attacks.").font(.caption).foregroundStyle(.secondary)
                    }.padding(.top, 8)
                }.font(.callout)
            }
        }.padding(20).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 18)
            .background(.indigo.opacity(0.08), in: RoundedRectangle(cornerRadius: 18))
            .overlay { RoundedRectangle(cornerRadius: 18).strokeBorder(.indigo.opacity(0.45)) }
    }
}
