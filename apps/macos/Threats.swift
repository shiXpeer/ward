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
        guard expiry.map({ $0 > now }) == true, let diagnostics, [1, 2, 3].contains(diagnostics.version) else { return nil }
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
        struct Check: Decodable { let id, kind: String; var path: String?; var purpose: String?; var locations: [Location]?; struct Location: Decodable { let root, path: String }; var needsFolder: Bool { kind.hasPrefix("workspace_") || locations?.contains(where: { $0.root == "workspace" }) == true } }
    }
}

struct ThreatCatalog: Decodable {
    var translation_key: String?
    let version: Int
    let scope: String
    let items: [ThreatArticle]
}
struct ThreatArticle: Decodable, Identifiable {
    let source, idValue: String
    var image: NewsImageDescriptor?
    var article: NewsArticleDescriptor?
    var products: [NewsProduct]?
    var headline, dek, kind, publisher, published, advice: String?
    var content_origin: String?
    var isWardReview: Bool { content_origin == "ward_review" }
    var subjects: [Subject]?
    var manual_checks: [ManualCheck]?
    struct Subject: Decodable { let kind, value: String }
    struct ManualCheck: Decodable { let label, command: String }
    var displayPublisher: String {
        let names = productTargets.map { $0.name.lowercased() }
        let sourceName = (publisher ?? source).components(separatedBy: " · ")
            .filter { !names.contains($0.lowercased()) }.joined(separator: " · ")
        return isWardReview ? "Ward · based on " + sourceName : sourceName
    }
    var categoryTitle: String {
        switch kind { case "attack": return "Attack"; case "breach": return "Data breach"; case "vulnerability": return "Security update"; case "research": return "Research"; default: return "News" }
    }
    var scopedSubjects: [Subject] {
        (subjects ?? []) + (products ?? []).filter { product in
            !(product.subjects ?? []).contains { $0.kind == "application_prefix" }
        }.flatMap { $0.subjects ?? [] }
    }
    func related(to report: Report) -> Bool {
        scopedSubjects.contains { subject in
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
    var summary: String?
    let severity, modified: String?
    let known_exploited: Bool?
    let references: [String]?
    var id: String { source + "\u{1f}" + idValue }
    var identities: Set<String> { Set([idValue] + (aliases ?? [])) }
    enum CodingKeys: String, CodingKey {
        case source, idValue = "id", aliases, summary, severity, modified, known_exploited, references
        case headline, dek, kind, publisher, published, advice, subjects, manual_checks, image, products, article, content_origin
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
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var filter = "devices"
    @State private var readerCheck = false
    @State private var search = ""
    @AppStorage(NewsLanguage.preferenceKey) private var newsLanguage = "original"
    @State private var translations: [String: NewsTranslatedStory] = [:]
    @State private var translating = false
    @State private var translationFailed = false
    @State private var translationRetry = 0
    @State private var completedTranslationIdentity = ""
    private var waitingForTranslation: Bool {
        targetLanguage != "original" && !articles.isEmpty && completedTranslationIdentity != translationIdentity
    }
    private var targetLanguage: String { NewsLanguage.target(newsLanguage) }
    private var translationIdentity: String { targetLanguage + (model.activeFeed?.uuidString ?? "") + (model.threatPublication?.catalog?.translation_key ?? "") + String(translationRetry) + articles.map { NewsTranslatedStory.fingerprint($0) }.joined() }
    @State private var reading: ThreatArticle?
    private var devices: [Device] {
        model.devices.filter { device in device.id == "local" || model.servers.contains(where: { $0.id == device.id }) }
    }
    // Raw CVE records remain in Findings, not in the editorial news feed.
    private var cases: [ThreatCase] { model.threatCases }
    private var newsArticles: [ThreatArticle] {
        let primary = Set(cases.filter { $0.related || $0.canCheck }.flatMap { $0.articles.map(\.id) })
        return articles.filter { !primary.contains($0.id) }
    }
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
        ZStack(alignment: .topLeading) {
        if let item = reading {
            NewsStoryView(model: model, item: item, related: related(item, index: ThreatEvidenceIndex(devices: devices)),
                          focusCheck: readerCheck, translation: translations[item.id], language: targetLanguage, sources: cases.first(where: { $0.articles.contains(where: { $0.id == item.id }) })?.articles ?? [item], backTitle: filter == "news" ? "All news" : "All threats", back: { reading = nil })
                .id(item.id).transition(reduceMotion ? .opacity : .opacity.combined(with: .move(edge: .trailing)))
        } else { feed.id("news-feed").transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(x: -24))) }
        }.animation(reduceMotion ? nil : .spring(response: 0.4, dampingFraction: 0.9), value: reading?.id)
        .task(id: translationIdentity) {
            let identity = translationIdentity
            translations = [:]; translationFailed = false; translating = false
            defer {
                if !Task.isCancelled && identity == translationIdentity { completedTranslationIdentity = identity; translating = false }
            }
            guard targetLanguage != "original", !articles.isEmpty else { return }
            translating = true
            do {
                let result = try await NewsTranslationAssets.load(language: targetLanguage, beacon: model.beacons.first { $0.id == model.activeFeed }, key: model.threatPublication?.catalog?.translation_key, stories: articles)
                try Task.checkCancellation()
                for item in articles { if let value = result.stories?.first(where: { $0.matches(item) }) { translations[item.id] = value } }
                translationFailed = !NewsTranslationAssets.covers(result, stories: articles)
            } catch { if !Task.isCancelled { translationFailed = true } }
        }
        .onChange(of: model.newsHomeRevision) { _, _ in reading = nil; search = ""; filter = "devices" }
    }
    private var feed: some View {
        let index = ThreatEvidenceIndex(devices: devices)
        let filtered = cases.filter { filter == "checkable" ? $0.canCheck : $0.related }
        return ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                HStack(spacing: 20) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Threats").font(.largeTitle.bold())
                        Text("Related threats and safe checks. More security stories in News.").foregroundStyle(.secondary)
                        if let latest = articles.compactMap({ ThreatPublication.date($0.published ?? "") }).max() {
                            Text("Latest publication · " + latest.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button {
                        Task {
                            await model.refreshThreats()
                            translationRetry += 1
                        }
                    } label: {
                        VStack(spacing: 6) {
                            Image(systemName: "arrow.clockwise").font(.system(size: 28, weight: .medium))
                                .rotationEffect(.degrees(model.loadingThreats ? 360 : 0))
                                .animation(model.loadingThreats && !reduceMotion ? .linear(duration: 1).repeatForever(autoreverses: false) : .default, value: model.loadingThreats)
                                .frame(width: 64, height: 64).background(.indigo.opacity(0.18), in: RoundedRectangle(cornerRadius: 18))
                            Text(model.loadingThreats ? "Refreshing…" : "Refresh").font(.caption.weight(.semibold))
                        }.frame(width: 90)
                    }.buttonStyle(.plain).disabled(model.loadingThreats || model.busy || model.checkingAppVersions)
                }.padding(24).frame(maxWidth: .infinity, minHeight: 148, alignment: .leading).wardBanner(tint: .indigo)
                HStack(spacing: 10) {
                    newsFilter("For my devices", value: "devices", count: cases.filter(\.related).count)
                    newsFilter("Can check", value: "checkable", count: cases.filter(\.canCheck).count)
                    newsFilter("News", value: "news", count: newsArticles.count)
                    Spacer()
                }
                if targetLanguage != "original" {
                    HStack(spacing: 8) {
                        if waitingForTranslation { ProgressView().controlSize(.small) }
                        Label(waitingForTranslation ? "Loading translation…" : translationFailed ? "Translation unavailable · original shown" : "Machine-translated news", systemImage: "character.bubble")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
                if !model.threatFeedIssue.isEmpty {
                    Label("Threat information could not be refreshed. Try again shortly.", systemImage: "info.circle")
                        .font(.callout).foregroundStyle(.secondary)
                }
                if waitingForTranslation || (articles.isEmpty && model.loadingThreats) {
                    HStack(spacing: 10) { ProgressView().controlSize(.small); Text(waitingForTranslation ? "Loading news in your language…" : "Loading threats…").foregroundStyle(.secondary) }
                        .frame(maxWidth: .infinity, minHeight: 160)
                } else if filter == "news" {
                    Text("From the wider security world").font(.title3.weight(.semibold))
                    if newsArticles.isEmpty {
                        ContentUnavailableView("No news to show", systemImage: "newspaper", description: Text("Refresh to check for new publications."))
                    }
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: 340), spacing: 18, alignment: .top)], alignment: .leading, spacing: 18) {
                        ForEach(newsArticles) { item in newsCard(item, related: related(item, index: index)) }
                    }
                } else {
                    if filtered.isEmpty {
                        ContentUnavailableView(filter == "checkable" ? "No checks available" : "No related threats in this feed",
                            systemImage: filter == "checkable" ? "checkmark.shield" : "shield",
                            description: Text(filter == "checkable" ? "Checks appear here when Ward has a verified diagnostic for this Mac." : "Matches use your latest device reports. This does not replace a full system scan."))
                        if filter == "devices" { Button("View this Mac", systemImage: "display") { openDevice("local") }.wardGlassButton() }
                    }
                    LazyVStack(spacing: 14) {
                        ForEach(filtered) { entry in
                            ThreatCaseCard(model: model, entry: entry,
                                displayed: translations[entry.item.id]?.applying(to: entry.item) ?? entry.item,
                                open: { readerCheck = false; reading = entry.item },
                                check: { readerCheck = true; reading = entry.item })
                        }
                    }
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
            .clipped()
    }
    private func categoryIcon(_ item: ThreatArticle) -> String {
        item.kind == "attack" ? "bolt.shield" : item.kind == "breach" ? "lock.open" : item.kind == "vulnerability" ? "shield.lefthalf.filled" : "newspaper"
    }
    private func byline(_ item: ThreatArticle) -> some View {
        HStack(spacing: 8) {
            Text(item.displayPublisher).font(.caption.weight(.semibold))
            Spacer()
            if let published = item.published ?? item.modified, let date = ThreatPublication.date(published) {
                Text(date.formatted(date: .abbreviated, time: .omitted)).font(.caption)
            }
        }.foregroundStyle(.secondary)
    }
    private func newsCard(_ item: ThreatArticle, related: Bool) -> some View {
        let canCheck = model.threatPublication?.supportsCheck(item) == true
        let receipt = model.diagnosticResults.first { $0.id == item.id }.flatMap { $0.completed ? $0 : nil }
        let current = receipt?.isCurrent(publication: model.threatPublication, report: devices.first { $0.id == "local" }?.report) == true
        return VStack(alignment: .leading, spacing: 0) {
            cover(item, related: related)
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    Label(item.categoryTitle, systemImage: categoryIcon(item)).font(.caption.weight(.semibold)).foregroundStyle(tint(item))
                    Spacer()
                    if let receipt {
                        Label(current ? "Checked on this Mac" : "Earlier check", systemImage: current ? "checkmark.circle.fill" : "clock.arrow.circlepath")
                            .font(.caption.weight(.semibold)).foregroundStyle(Color.green)
                            .help(receipt.title + (receipt.finished.map { " · " + $0.formatted(date: .abbreviated, time: .shortened) } ?? ""))
                    } else if canCheck {
                        Label("Check available", systemImage: "checkmark.shield").font(.caption.weight(.semibold)).foregroundStyle(.indigo)
                    }
                }
                byline(item)
                NewsProductsView(item: item, devices: devices, expanded: false)
                Text(translations[item.id]?.headline ?? headline(item)).font(.title3.weight(.semibold)).multilineTextAlignment(.leading)
                        .lineLimit(3).frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
                        .contentShape(Rectangle())
                Text(translations[item.id]?.dek ?? excerpt(item)).font(.callout).foregroundStyle(.secondary).lineLimit(3)
                    .frame(maxWidth: .infinity, alignment: .leading).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                HStack(spacing: 10) {
                    Button { readerCheck = false; reading = item } label: { Label("Read story", systemImage: "arrow.right") }.buttonStyle(.plain).foregroundStyle(.indigo)
                    Spacer()
                    if canCheck && receipt == nil {
                        Button { readerCheck = true; reading = item } label: {
                            Label("Check this Mac", systemImage: "checkmark.shield")
                        }.wardGlassButton().disabled(model.busy || model.checkingAppVersions || model.loadingThreats)
                    }
                }.frame(height: 30)
            }.padding(18).frame(maxHeight: .infinity, alignment: .top)
        }.frame(height: 440).background(.quaternary, in: RoundedRectangle(cornerRadius: 20))
            .clipShape(RoundedRectangle(cornerRadius: 20))
            .overlay {
                if receipt != nil {
                    RoundedRectangle(cornerRadius: 20).strokeBorder(LinearGradient(colors: [.green.opacity(0.95), .mint.opacity(0.85), .green.opacity(0.65)], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 2.5)
                } else { RoundedRectangle(cornerRadius: 20).strokeBorder(related ? tint(item).opacity(0.35) : Color.primary.opacity(0.09)) }
            }
            .contentShape(RoundedRectangle(cornerRadius: 20))
            .onTapGesture { readerCheck = false; reading = item }
            .accessibilityAction(named: Text("Read story")) { readerCheck = false; reading = item }
            .animation(reduceMotion ? nil : .easeInOut(duration: 0.25), value: receipt?.finished_at)
            .wardPointer()
            .onContinuousHover { phase in
                switch phase {
                case .active: NSCursor.pointingHand.set()
                case .ended: NSCursor.arrow.set()
                }
            }
    }
}

private struct ThreatCaseCard: View {
    @ObservedObject var model: WardModel
    let entry: ThreatCase
    let displayed: ThreatArticle
    let open: () -> Void
    let check: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Label(entry.disposition.title, systemImage: entry.disposition.symbol)
                    .font(.callout.weight(.semibold)).foregroundStyle(entry.disposition.color)
                Spacer()
                if entry.articles.count > 1 { Label("\(entry.articles.count) sources", systemImage: "doc.on.doc").font(.caption).foregroundStyle(.secondary) }
            }
            Text(displayed.headline ?? "Security issue").font(.title3.weight(.semibold))
                .fixedSize(horizontal: false, vertical: true).frame(maxWidth: 920, alignment: .leading)
            NewsProductsView(item: entry.item, devices: entry.devices, expanded: false)
            HStack(spacing: 10) {
                ForEach(entry.devices.prefix(3)) { device in
                    Label(device.name, systemImage: device.id == "local" ? "desktopcomputer" : "server.rack")
                        .font(.caption).padding(.horizontal, 9).padding(.vertical, 5)
                        .background(.primary.opacity(0.06), in: Capsule())
                }
                if entry.devices.count > 3 { Text("+\(entry.devices.count - 3)").font(.caption).foregroundStyle(.secondary) }
            }
            Text(entry.explanation).font(.callout).foregroundStyle(.secondary)
            HStack(spacing: 10) {
                if entry.canCheck {
                    Button(action: check) { Label(entry.receipt == nil ? "Check this Mac" : "Check again", systemImage: "checkmark.shield") }
                        .wardGlassButton(prominent: true)
                }
                Button(action: open) { Label(entry.canCheck ? "Read report" : "Review guidance", systemImage: "arrow.right") }.wardGlassButton()
                Spacer()
                if let date = entry.receipt?.finished {
                    Text("This Mac · " + date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                } else if !entry.canCheck { Text("No automatic check yet").font(.caption).foregroundStyle(.secondary) }
            }.controlSize(.small)
        }.padding(20).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 18)
            .overlay { RoundedRectangle(cornerRadius: 18).strokeBorder(entry.disposition.color.opacity(entry.disposition == .review ? 0.25 : 0.6), lineWidth: 1.5) }
            .contentShape(RoundedRectangle(cornerRadius: 18)).onTapGesture(perform: open).wardPointer()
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
            } else {
                ZStack {
                    Circle().fill(.white.opacity(0.035)).frame(width: 210, height: 210).offset(x: 100, y: -70)
                    Circle().strokeBorder(.white.opacity(0.06), lineWidth: 1).frame(width: 160, height: 160).offset(x: -110, y: 80)
                    Image(systemName: "newspaper").font(.system(size: 42, weight: .light))
                        .foregroundStyle(.white.opacity(0.35))
                }.frame(width: proxy.size.width, height: proxy.size.height).clipped().accessibilityHidden(true)
            }
        }.task(id: (image?.sha256 ?? "") + (beacon?.feed ?? "")) {
            bitmap = nil
            if let image { bitmap = await NewsImages.load(image, beacon: beacon) }
        }
    }
}

struct NewsSoftwareVersion: Identifiable {
    enum Status { case update, current, stale, unknown }
    let id, name, device, installed, latest: String
    let applicationID: String?
    let symbol: String
    let status: Status
    var canUpdate = false
}

private struct NewsSoftwareVersionsView: View {
    @ObservedObject var model: WardModel
    let item: ThreatArticle
    private struct UpdateTarget: Identifiable { let id: String }
    @State private var updateTarget: UpdateTarget?
    var body: some View {
        let rows = model.newsSoftwareVersions(for: item)
        if !rows.isEmpty {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("On your devices").font(.headline)
                    Spacer()
                    if rows.contains(where: { $0.applicationID != nil }) {
                        Button(model.checkingAppVersions ? "Checking…" : "Check versions") {
                            Task { await model.checkNewsSoftwareVersions() }
                        }.wardGlassButton().disabled(model.checkingAppVersions || model.busy)
                    }
                }
                ForEach(rows) { row in
                    HStack(alignment: .top, spacing: 10) {
                        Group {
                            if let icon = NewsProductIcons.icon(row.applicationID) { Image(nsImage: icon).resizable() }
                            else { Image(systemName: row.symbol).resizable().scaledToFit().foregroundStyle(.indigo) }
                        }.frame(width: 24, height: 24)
                        VStack(alignment: .leading, spacing: 3) {
                            Text(row.name + " · " + row.device).font(.callout.weight(.semibold))
                            Text(row.installed.isEmpty ? "Installed version unavailable" : row.installed + (row.status == .update ? " → " + row.latest : ""))
                                .font(.callout.monospaced()).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: 8)
                        Label(title(row.status), systemImage: symbol(row.status))
                            .font(.caption.weight(.semibold)).foregroundStyle(tint(row.status))
                        if row.canUpdate, let identifier = row.applicationID {
                            Button("Update") { updateTarget = UpdateTarget(id: identifier) }
                                .wardGlassButton(prominent: true)
                                .disabled(model.checkingAppVersions || model.busy || model.newsUpdateInProgress)
                        }
                    }
                }
            }.padding(14).background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 12))
                .sheet(item: $updateTarget) { target in NewsApplicationUpdateSheet(model: model, bundleID: target.id) }
        }
    }
    private func title(_ status: NewsSoftwareVersion.Status) -> String {
        switch status { case .update: return "Update available"; case .current: return "Latest version"; case .stale: return "Check again"; case .unknown: return "Latest version unknown" }
    }
    private func symbol(_ status: NewsSoftwareVersion.Status) -> String {
        switch status { case .update: return "arrow.up.circle.fill"; case .current: return "checkmark.circle.fill"; case .stale: return "clock.arrow.circlepath"; case .unknown: return "questionmark.circle" }
    }
    private func tint(_ status: NewsSoftwareVersion.Status) -> Color {
        switch status { case .update: return .orange; case .current: return .green; case .stale, .unknown: return .secondary }
    }
}

struct NewsArticleDescriptor: Decodable {
    let name, sha256, source_url: String
    let bytes: Int
}
struct NewsArticleDocument: Decodable {
    struct Block: Decodable { let kind, text: String }
    let version: Int
    let source_url: String
    let blocks: [Block]
    let truncated: Bool?
    static func decode(_ data: Data, descriptor: NewsArticleDescriptor) throws -> Self {
        guard data.count == descriptor.bytes, data.count <= 64 * 1024,
              SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == descriptor.sha256 else {
            throw WardError("Article could not be verified.")
        }
        let document = try JSONDecoder().decode(Self.self, from: data)
        guard document.version == 1, document.source_url == descriptor.source_url,
              (1...96).contains(document.blocks.count),
              document.blocks.allSatisfy({ ["paragraph", "heading", "list", "code"].contains($0.kind) && !$0.text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && $0.text.utf8.count <= 4096 && !$0.text.contains("\0") }),
              document.blocks.reduce(0, { $0 + $1.text.utf8.count }) <= 48 * 1024 else { throw WardError("Unsupported article text.") }
        return document
    }
}
@MainActor enum NewsArticleAssets {
    private static let cache: NSCache<NSString, NSData> = {
        let cache = NSCache<NSString, NSData>(); cache.countLimit = 128; cache.totalCostLimit = 8 * 1024 * 1024; return cache
    }()
    static func requestURL(_ article: NewsArticleDescriptor, origin: URL) throws -> URL {
        guard origin.scheme == "https", origin.user == nil, origin.host != nil,
              article.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              article.name == "news-article-" + article.sha256 + ".json", (1...65536).contains(article.bytes) else {
            throw WardError("Invalid signed article descriptor.")
        }
        // source_url is attribution only. The client never fetches it automatically.
        return origin.appendingPathComponent("v1").appendingPathComponent(article.name)
    }
    static func load(_ article: NewsArticleDescriptor, beacon: Beacon?) async throws -> NewsArticleDocument {
        guard let beacon else { throw WardError("News source unavailable.") }
        let url = try requestURL(article, origin: Wire.origin(beacon.feed))
        if let saved = cache.object(forKey: article.sha256 as NSString) {
            return try NewsArticleDocument.decode(saved as Data, descriptor: article)
        }
        let session = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (bytes, response) = try await session.bytes(for: URLRequest(url: url, timeoutInterval: 15))
        guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.mimeType == "application/json" else {
            throw WardError("Article text is unavailable.")
        }
        var data = Data()
        for try await byte in bytes {
            guard data.count < article.bytes else { throw WardError("Article exceeds declared size.") }
            data.append(byte)
        }
        let result = try NewsArticleDocument.decode(data, descriptor: article)
        cache.setObject(data as NSData, forKey: article.sha256 as NSString, cost: data.count)
        return result
    }
}
private struct NewsArticleText: View {
    let item: ThreatArticle
    let displayItem: ThreatArticle
    let beacon: Beacon?
    let language: String
    let translationKey: String?
    @State private var translatedBlocks: [NewsArticleDocument.Block]?
    @State private var completedArticleIdentity = ""
    private var articleIdentity: String { (item.article?.sha256 ?? "") + (beacon?.feed ?? "") + language }
    private var waitingForArticleTranslation: Bool { language != "original" && completedArticleIdentity != articleIdentity }
    @State private var translationUnavailable = false
    @State private var document: NewsArticleDocument?
    @State private var loading = false
    @State private var failed = false
    private var hasEditorialText: Bool { displayItem.summary?.isEmpty == false && displayItem.summary != displayItem.dek }
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if waitingForArticleTranslation {
                HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Loading article in your language…").font(.callout).foregroundStyle(.secondary) }
            } else if let document {
                ForEach(Array((language == "original" ? document.blocks : translatedBlocks ?? document.blocks).enumerated()), id: \.offset) { _, block in
                    if block.text.trimmingCharacters(in: .whitespacesAndNewlines) != displayItem.dek {
                        if block.kind == "heading" { Text(block.text).font(.title3.weight(.semibold)).padding(.top, 6) }
                        else if block.kind == "list" { HStack(alignment: .top, spacing: 10) { Text("•"); Text(block.text) }.font(.system(size: 17)).lineSpacing(5) }
                        else if block.kind == "code" { Text(block.text).font(.system(.callout, design: .monospaced)).padding(12).frame(maxWidth: .infinity, alignment: .leading).background(.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 10)) }
                        else { Text(block.text).font(.system(size: 17)).lineSpacing(6) }
                    }
                }.textSelection(.enabled)
                if document.truncated == true { Text("This long article continues at the source.").font(.callout).foregroundStyle(.secondary) }
            } else if hasEditorialText, let summary = displayItem.summary {
                Text(summary).font(.system(size: 17)).lineSpacing(6).textSelection(.enabled)
            } else if loading {
                HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Loading article…").font(.callout).foregroundStyle(.secondary) }
            } else {
                Label(failed ? "Article text could not be loaded. Open the source below." : "This source has not provided readable article text. Open the original below.", systemImage: "doc.text")
                    .font(.callout).foregroundStyle(.secondary)
            }
            if language != "original", document != nil, !waitingForArticleTranslation {
                if loading { HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Translating article…").font(.callout).foregroundStyle(.secondary) } }
                else if translationUnavailable { Text("Translation unavailable · original text is shown.").font(.callout).foregroundStyle(.secondary) }
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
            .task(id: articleIdentity) {
                let identity = articleIdentity
                defer { if !Task.isCancelled && identity == articleIdentity { completedArticleIdentity = identity; loading = false } }
                document = nil; translatedBlocks = nil; translationUnavailable = false; failed = false; loading = false
                guard let article = item.article else { return }
                loading = true
                do {
                    let loaded = try await NewsArticleAssets.load(article, beacon: beacon); try Task.checkCancellation(); document = loaded
                    if language != "original" {
                        do {
                            let translated = try await NewsTranslationAssets.load(language: language, beacon: beacon, key: translationKey, item: item)
                            try Task.checkCancellation()
                            guard translated.source == item.source, translated.id == item.idValue, translated.article_sha256 == article.sha256,
                                  let blocks = translated.blocks, blocks.count == loaded.blocks.count,
                                  zip(blocks, loaded.blocks).allSatisfy({ $0.kind == $1.kind && !$0.text.isEmpty && $0.text.utf8.count <= 16384 && ($0.kind != "code" || $0.text == $1.text) }) else { throw WardError("Article translation mismatch.") }
                            translatedBlocks = blocks
                        } catch { if !Task.isCancelled { translationUnavailable = true } }
                    }
                }
                catch { failed = true }
            }
    }
}

private struct NewsStoryView: View {
    @ObservedObject var model: WardModel
    let item: ThreatArticle
    let related: Bool
    let focusCheck: Bool
    let translation: NewsTranslatedStory?
    let language: String
    let sources: [ThreatArticle]
    let backTitle: String
    @State private var showOriginal = false
    private var translatedItem: ThreatArticle { showOriginal ? item : translation?.applying(to: item) ?? item }
    private var sourceReferences: [String] {
        var seen = Set<String>()
        return ([item] + sources).flatMap { $0.references ?? [] }.filter { seen.insert($0).inserted }
    }
    let back: () -> Void
    @State private var copied = ""
    private var canCheck: Bool { model.threatPublication?.supportsCheck(item) == true }
    private var color: Color { item.kind == "attack" ? .orange : item.kind == "breach" ? .pink : .indigo }
    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    Button(action: back) { Label("All news", systemImage: "chevron.left") }.wardGlassButton().wardPointer()
                    if language != "original" {
                        HStack(spacing: 10) {
                            Label(showOriginal || translation == nil ? (item.isWardReview ? "Ward overview" : "Source language") : "Machine translation", systemImage: "character.bubble").font(.callout).foregroundStyle(.secondary)
                            Button(showOriginal ? "Show translation" : "Untranslated text") { showOriginal.toggle() }.buttonStyle(.bordered).controlSize(.small)
                        }
                    }
                    Text(translatedItem.headline ?? "Security news").font(.system(size: 32, weight: .bold))
                        .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
                        .frame(maxWidth: canCheck ? .infinity : 768, alignment: .leading)
                    if geometry.size.width > 1040 && canCheck {
                        HStack(alignment: .top, spacing: 32) {
                            storyContent(wide: true).frame(maxWidth: .infinity, alignment: .leading)
                            checkColumn.frame(width: 320)
                        }
                    } else {
                        if canCheck { checkColumn }
                        storyContent(wide: false).frame(maxWidth: canCheck ? .infinity : 768, alignment: .leading)
                    }
                }.frame(maxWidth: 1120, alignment: .leading).padding(28).frame(maxWidth: .infinity)
            }
        }
    }
    private var checkColumn: some View {
        VStack(spacing: 12) {
            NewsCheckPanel(model: model, item: item)
        }
    }
    private func storyContent(wide: Bool) -> some View {
        VStack(alignment: .leading, spacing: 22) {
            NewsProductsView(item: item, devices: model.devices.filter { device in device.id == "local" || model.servers.contains(where: { $0.id == device.id }) }, expanded: true)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { metadata }
                VStack(alignment: .leading, spacing: 8) { metadata }
            }
            NewsSoftwareVersionsView(model: model, item: item)
            if let dek = translatedItem.dek {
                Text(dek).font(.title3).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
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
        Text(item.displayPublisher).font(.callout.weight(.semibold)).foregroundStyle(.secondary)
        if let value = item.published, let date = ThreatPublication.date(value) {
            Text(date.formatted(date: .abbreviated, time: .omitted)).font(.callout).foregroundStyle(.secondary)
        }
        Text(item.categoryTitle).font(.caption.weight(.medium)).padding(.horizontal, 10).padding(.vertical, 5)
            .background(color.opacity(0.12), in: Capsule()).foregroundStyle(color)
    }
    private var articleBody: some View {
        VStack(alignment: .leading, spacing: 24) {
            NewsArticleText(item: item, displayItem: translatedItem, beacon: model.beacons.first { $0.id == model.activeFeed }, language: showOriginal ? "original" : language, translationKey: model.threatPublication?.catalog?.translation_key)
            if let advice = translatedItem.advice, !advice.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    Label("What you can do", systemImage: "lightbulb").font(.title3.weight(.semibold))
                    Text(advice).font(.body).lineSpacing(4).textSelection(.enabled)
                }.padding(20).frame(maxWidth: .infinity, alignment: .leading).background(color.opacity(0.09), in: RoundedRectangle(cornerRadius: 16))
            }
            if !canCheck && !(item.manual_checks ?? []).isEmpty { NewsCheckCommands(model: model, item: item) }
            Divider()
            VStack(alignment: .leading, spacing: 10) {
                Text("Reporting & sources").font(.headline)
                ForEach(Array(sourceReferences.prefix(12).enumerated()), id: \.offset) { _, value in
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
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var animateCheck = false
    @State private var showingCommands = false
    private var checking: Bool { model.checkingThreatID == item.id }
    private var folderChecks: [NewsDiagnosticPolicy.Recipe.Check] { model.threatPublication?.recipe(item)?.checks?.filter(\.needsFolder) ?? [] }
    private var kitCheck: Bool { folderChecks.contains { $0.kind == "credential_destinations" } }
    private var saved: ThreatDiagnosticResult? { model.diagnosticResults.first { $0.id == item.id } }
    private var current: Bool {
        saved?.isCurrent(publication: model.threatPublication, report: model.devices.first { $0.id == "local" }?.report) == true
    }
    private var plan: [(id: String, kind: String)] {
        let checks = model.threatPublication?.recipe(item)?.checks ?? []
        let prefix: [(id: String, kind: String)] = checks.first?.purpose == nil ? [("inventory", "inventory"), ("versions", "version_matching")] : [("inventory", "inventory")]
        return prefix + checks.filter { !$0.needsFolder || (checking ? model.diagnosticFolderCheck : saved?.scope != nil) }.map { ($0.id, $0.kind) }
    }
    private func state(_ id: String) -> String {
        if (checking || current), model.diagnosticRunID == item.id, let event = model.diagnosticSteps.first(where: { $0.id == id }) {
            if event.status == "running" && !checking { return "failed" }
            return event.status == "present" && model.threatPublication?.recipe(item)?.checks?.first(where: { $0.id == id })?.purpose == "context" ? "completed" : event.status ?? "unknown"
        }
        if checking { return "pending" }
        if current, let saved {
            if id == "inventory" { return saved.status == "failed" && saved.evidence.isEmpty ? "failed" : "completed" }
            if let evidence = saved.evidence.first(where: { $0.check_id == id }) { return evidence.status == "present" && model.threatPublication?.recipe(item)?.checks?.first(where: { $0.id == id })?.purpose == "context" ? "completed" : evidence.status }
            return "skipped"
        }
        if model.diagnosticRunID == item.id && !model.diagnosticIssue.isEmpty { return "skipped" }
        return "pending"
    }
    private func stepOutcome(_ id: String, kind: String, status: String) -> String {
        if folderChecks.contains(where: { $0.id == id }), saved?.scope == nil, !checking { return "Not checked — choose a folder below" }
        if status == "pending" { return "Waiting" }
        if status == "skipped" { return "Not needed or not run in this check" }
        if !checking, current, let value=saved?.evidence.first(where: { $0.check_id==id })?.observed {
            if status=="unknown" { return value + " · vendor patch status unverified" }
            return value + " · " + ThreatCheckEvent.outcome(status)
        }
        return ThreatCheckEvent.outcome(status)
    }
    @ViewBuilder private func assessment(_ name: String, _ value: String?) -> some View {
        let attention = ["present", "indicators_observed"].contains(value ?? "")
        let absent = ["absent", "indicators_not_observed"].contains(value ?? "")
        let text = attention ? "Needs attention" : absent ? "No match in checked scope" : value == "unknown" ? "Could not fully check" : "Not checked"
        HStack(spacing: 6) { Image(systemName: attention ? "exclamationmark.circle.fill" : "circle").foregroundStyle(attention ? Color.orange : .secondary); Text(name + ": " + text) }.font(.caption)
    }
    private func tint(_ status: String) -> Color {
        switch status { case "completed", "absent", "not_observed", "condition_not_observed": return .green
        case "conditions_observed", "vulnerable_version", "indicators_observed", "failed": return .red
        case "pending", "skipped": return .secondary
        default: return .orange }
    }
    private func symbol(_ status: String) -> String {
        switch status { case "completed", "absent", "not_observed", "condition_not_observed": return "checkmark.circle.fill"
        case "conditions_observed", "vulnerable_version", "indicators_observed", "failed": return "xmark.circle.fill"
        case "pending": return "circle"
        case "skipped": return "minus.circle"
        default: return "exclamationmark.circle.fill" }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Label("CHECK AVAILABLE IN WARD", systemImage: "checkmark.shield.fill")
                    .font(.caption.weight(.bold)).tracking(0.4).foregroundStyle(.indigo)
            }
            Text("Check this issue on your Mac").font(.title3.weight(.semibold))
            Text(checking ? "Checking this issue on your Mac…" : "See whether this issue applies here. Read-only; nothing is changed.")
                .font(.callout).foregroundStyle(.secondary).lineLimit(2).frame(height: 36, alignment: .topLeading)
            Button {
                if checking { model.cancelThreatCheck() }
                else { Task { await model.checkThreat(item) } }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: checking ? "arrow.triangle.2.circlepath" : "play.fill")
                        .rotationEffect(.degrees(checking && animateCheck ? 360 : 0))
                        .animation(checking && !reduceMotion ? .linear(duration: 1.4).repeatForever(autoreverses: false) : .default, value: animateCheck)
                        .id(checking)
                    Text(checking ? "Cancel check" : (saved == nil ? "Start check" : "Check again"))
                }.font(.body.weight(.semibold)).frame(maxWidth: .infinity).padding(.vertical, 12)
                    .foregroundStyle(.white).background(Color.indigo, in: RoundedRectangle(cornerRadius: 12))
            }.buttonStyle(.plain).wardPointer()
                .disabled(!checking && (model.busy || model.checkingAppVersions || model.loadingThreats))
            Button { showingCommands = true } label: {
                HStack(spacing: 8) {
                    Label("Show commands to check", systemImage: "terminal")
                    Spacer(minLength: 4)
                    Image(systemName: "chevron.right").font(.caption.weight(.semibold))
                }.frame(maxWidth: .infinity).padding(.vertical, 1)
            }.wardGlassButton().wardPointer().font(.callout).help("Show the commands used for this check")
            if !folderChecks.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Button { Task { await model.checkThreat(item, selectFolder: true) } } label: {
                        Label(kitCheck ? "Check agent kit…" : "Check project folder…", systemImage: "folder.badge.gearshape")
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }.wardGlassButton().wardPointer().disabled(model.busy || model.checkingAppVersions || model.loadingThreats)
                    if let saved, saved.scope == nil, !checking {
                        Text(kitCheck ? "Agent kit: not checked" : "Project folder: not checked").font(.caption.weight(.medium)).foregroundStyle(.secondary)
                    }
                    Text(kitCheck ? "Optional: choose the folder containing spec.yaml to compare where the kit sends credentials. No code is run or keys read." : "Optional: choose a project folder to inspect its configuration. No project code is run.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            Text(checking || (current && saved != nil) ? "Check activity" : "What Ward will do").font(.headline)
            VStack(alignment: .leading, spacing: 8) {
                ForEach(plan, id: \.id) { step in
                    let status = state(step.id)
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: status == "running" ? "arrow.triangle.2.circlepath" : symbol(status))
                            .foregroundStyle(status == "running" ? Color.indigo : tint(status)).frame(width: 18, height: 18)
                            .rotationEffect(.degrees(status == "running" && animateCheck ? 360 : 0))
                            .animation(status == "running" && !reduceMotion ? .linear(duration: 1.4).repeatForever(autoreverses: false) : .easeOut(duration: 0.2), value: animateCheck)
                            .animation(status == "running" && !reduceMotion ? .linear(duration: 1.4).repeatForever(autoreverses: false) : .easeOut(duration: 0.2), value: status)
                            .contentTransition(.symbolEffect(.replace))
                            .id(status)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(ThreatCheckEvent.title(step.kind)).font(.callout.weight(.medium))
                            Text(stepOutcome(step.id,kind:step.kind,status:status))
                                .font(.caption).foregroundStyle(tint(status)).lineLimit(1)
                                .frame(height: 14, alignment: .topLeading).opacity(status == "pending" ? 0 : 1)
                        }
                    }.frame(height: 34, alignment: .top)
                }
            }
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                if checking {
                    Label("Checking this Mac", systemImage: "waveform.path.ecg").foregroundStyle(.indigo)
                        .symbolEffect(.variableColor, options: .repeating, isActive: !reduceMotion)
                    Text("The steps above update as each observation finishes.").font(.callout).foregroundStyle(.secondary)
                } else if let saved {
                    Label(saved.title, systemImage: current ? symbol(saved.status) : "clock.arrow.circlepath").foregroundStyle(current ? tint(saved.status) : .orange)
                    Text(current ? saved.plainSummary : "Previous result. Run again for the current database and software.").font(.callout).foregroundStyle(.secondary)
                    if let date = saved.finished { Text(date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary) }
                } else {
                    Label("Ready to check", systemImage: "checkmark.shield").foregroundStyle(.secondary)
                    Text("Start when you are ready. Results will appear here.").font(.callout).foregroundStyle(.secondary)
                }
            }.font(.headline).frame(minHeight: 82, alignment: .topLeading)
            if current, let saved, saved.version == 2 {
                VStack(alignment: .leading, spacing: 5) {
                    if let scope=saved.scope { Text("Folder: " + URL(fileURLWithPath:scope).lastPathComponent).font(.caption).foregroundStyle(.secondary) }
                    assessment("Version", saved.version_status)
                    assessment("Configuration", saved.configuration_status)
                    assessment("Published traces", saved.compromise)
                    Text("Missing traces do not rule out compromise.").font(.caption).foregroundStyle(.secondary)
                }
            }
            if model.diagnosticRunID == item.id && !model.diagnosticIssue.isEmpty {
                Label(model.diagnosticIssue, systemImage: "exclamationmark.circle").font(.callout).foregroundStyle(.orange)
            }
        }.padding(20).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 18)
            .background(.indigo.opacity(0.08), in: RoundedRectangle(cornerRadius: 18))
            .overlay {
                RoundedRectangle(cornerRadius: 18).strokeBorder(.indigo.opacity(checking && animateCheck ? 0.9 : 0.45), lineWidth: 1)
                    .shadow(color: .indigo.opacity(checking && animateCheck ? 0.25 : 0), radius: 8)
                    .animation(checking && !reduceMotion ? .easeInOut(duration: 1.1).repeatForever(autoreverses: true) : .default, value: animateCheck)
                    .id(checking)
            }
            .onChange(of: checking, initial: true) { _, value in animateCheck = value && !reduceMotion }
            .sheet(isPresented: $showingCommands) {
                VStack(alignment: .leading, spacing: 16) {
                    HStack {
                        Label("Check commands", systemImage: "terminal").font(.title2.weight(.semibold))
                        Spacer()
                        Button("Done") { showingCommands = false }.wardGlassButton().keyboardShortcut(.cancelAction)
                    }
                    ScrollView { NewsCheckCommands(model: model, item: item, expanded: true) }
                }.padding(24).frame(width: min(760, (NSScreen.main?.visibleFrame.width ?? 1000) - 80), height: min(480, (NSScreen.main?.visibleFrame.height ?? 900) - 100))
            }
    }
}

struct NewsProduct: Decodable {
    let name, kind: String
    var subjects: [ThreatArticle.Subject]?
}
struct NewsProductTarget: Identifiable {
    let id, name, kind: String
    var applicationID: String?
    var device: String?
    var symbol: String {
        switch kind { case "application": return "app.fill"; case "os": return "desktopcomputer"; case "package": return "shippingbox.fill"; case "service": return "network"; case "container": return "shippingbox"; case "platform": return "globe"; default: return "shield" }
    }
}

extension ThreatArticle {
    var productTargets: [NewsProductTarget] {
        let named = (products ?? []).map { NewsProductTarget(id: "product:" + $0.name, name: $0.name, kind: $0.kind,
            applicationID: $0.subjects?.first(where: { $0.kind == "application_id" })?.value) }
        if !named.isEmpty { return named }
        var seen = Set<String>()
        return (subjects ?? []).compactMap { subject -> NewsProductTarget? in
            guard seen.insert(subject.kind + subject.value).inserted else { return nil }
            switch subject.kind {
            case "package": return NewsProductTarget(id: subject.kind + subject.value, name: subject.value, kind: "package")
            case "os", "distribution": return NewsProductTarget(id: subject.kind + subject.value, name: subject.value == "darwin" ? "macOS" : subject.value.capitalized, kind: "os")
            default: return nil
            }
        }
    }
    func presentProducts(devices: [Device]) -> [NewsProductTarget] {
        let selectors = scopedSubjects
        var seen = Set<String>(), found: [NewsProductTarget] = []
        for device in devices {
            let inventory = device.report.inventory
            let deviceName = device.id == "local" ? "This Mac" : device.name
            for selector in selectors {
                switch selector.kind {
                case "application_id", "application_prefix":
                    for app in inventory.applications where selector.kind == "application_id" ? app.identifier == selector.value : selector.value.hasSuffix(".") && app.identifier.hasPrefix(selector.value) {
                        let key = device.id + ":app:" + app.identifier
                        if seen.insert(key).inserted { found.append(NewsProductTarget(id: key, name: app.name, kind: "application", applicationID: device.id == "local" ? app.identifier : nil, device: deviceName)) }
                    }
                case "package":
                    if inventory.packages.contains(where: { $0.name == selector.value }) {
                        let key = device.id + ":package:" + selector.value
                        if seen.insert(key).inserted { found.append(NewsProductTarget(id: key, name: selector.value, kind: "package", device: deviceName)) }
                    }
                case "os", "distribution":
                    if selector.kind == "os" ? inventory.host.os == selector.value : inventory.host.release?["ID"] == selector.value {
                        let key = device.id + ":os"
                        if seen.insert(key).inserted { found.append(NewsProductTarget(id: key, name: inventory.host.release?["NAME"] ?? (selector.value == "darwin" ? "macOS" : selector.value.capitalized), kind: "os", device: deviceName)) }
                    }
                    for container in inventory.containers ?? [] {
                        if selector.kind == "os" ? container.os == selector.value : container.release?["ID"] == selector.value {
                            let key = device.id + ":container:" + (container.id ?? container.name)
                            if seen.insert(key).inserted { found.append(NewsProductTarget(id: key, name: container.system, kind: "container", device: deviceName + " · " + container.name)) }
                        }
                    }
                default: break
                }
            }
        }
        return found
    }
}

@MainActor private enum NewsProductIcons {
    static let cache = NSCache<NSString, NSImage>()
    static func icon(_ identifier: String?) -> NSImage? {
        guard let identifier, !identifier.isEmpty else { return nil }
        if let image = cache.object(forKey: identifier as NSString) { return image }
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: identifier) else { return nil }
        let image = NSWorkspace.shared.icon(forFile: url.path)
        cache.setObject(image, forKey: identifier as NSString)
        return image
    }
}
private struct NewsProductsView: View {
    let item: ThreatArticle
    let devices: [Device]
    let expanded: Bool
    private var targets: [NewsProductTarget] {
        let named = item.productTargets
        guard expanded else { return named }
        var targets = named
        for present in item.presentProducts(devices: devices) {
            if let index = targets.firstIndex(where: { $0.name.caseInsensitiveCompare(present.name) == .orderedSame }) {
                let old = targets[index]
                let device = [old.device, present.device].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: ", ")
                targets[index] = NewsProductTarget(id: old.id, name: old.name, kind: old.kind,
                    applicationID: present.applicationID ?? old.applicationID, device: device)
            } else { targets.append(present) }
        }
        return targets
    }
    var body: some View {
        if !targets.isEmpty {
            NewsChipFlow(spacing: 6) {
                ForEach(expanded ? targets : Array(targets.prefix(2))) { target in chip(target) }
                if !expanded && targets.count > 2 { Text("+\(targets.count - 2)").font(.caption.weight(.semibold)).foregroundStyle(.secondary) }
            }
        }
    }
    private func applicationIcon(_ target: NewsProductTarget) -> NSImage? {
        if let icon = NewsProductIcons.icon(target.applicationID) { return icon }
        guard target.kind == "application", target.device == nil,
              let product = item.products?.first(where: { $0.name == target.name }),
              let selectors = product.subjects,
              let local = devices.first(where: { $0.id == "local" }) else { return nil }
        for app in local.report.inventory.applications {
            if selectors.contains(where: { $0.kind == "application_id" ? $0.value == app.identifier : $0.kind == "application_prefix" && $0.value.hasSuffix(".") && app.identifier.hasPrefix($0.value) }),
               let icon = NewsProductIcons.icon(app.identifier) { return icon }
        }
        return nil
    }
    private func chip(_ target: NewsProductTarget) -> some View {
        HStack(spacing: 7) {
            if let icon = applicationIcon(target) {
                Image(nsImage: icon).resizable().frame(width: 18, height: 18)
            } else {
                Image(systemName: target.symbol).font(.system(size: 14)).foregroundStyle(.indigo).frame(width: 18)
            }
            Text(target.name + (target.device.map { " · " + $0 } ?? ""))
                .font(.caption.weight(.medium)).lineLimit(1)
        }.padding(.horizontal, 8).padding(.vertical, 5)
            .background(.indigo.opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
            .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(.indigo.opacity(0.2)) }
    }
}

private struct NewsChipFlow: Layout {
    let spacing: CGFloat
    private func positions(_ width: CGFloat, _ subviews: Subviews) -> ([CGPoint], CGSize) {
        var points: [CGPoint] = [], x: CGFloat = 0, y: CGFloat = 0, rowHeight: CGFloat = 0, used: CGFloat = 0
        for view in subviews {
            let ideal = view.sizeThatFits(.unspecified)
            let size = view.sizeThatFits(ProposedViewSize(width: min(width, ideal.width), height: nil))
            if x > 0 && x + size.width > width { x = 0; y += rowHeight + spacing; rowHeight = 0 }
            points.append(CGPoint(x: x, y: y)); x += size.width + spacing
            rowHeight = max(rowHeight, size.height); used = max(used, x - spacing)
        }
        return (points, CGSize(width: used, height: y + rowHeight))
    }
    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        positions(proposal.width ?? 1000, subviews).1
    }
    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let points = positions(bounds.width, subviews).0
        for (index, view) in subviews.enumerated() {
            let ideal = view.sizeThatFits(.unspecified)
            view.place(at: CGPoint(x: bounds.minX + points[index].x, y: bounds.minY + points[index].y),
                       proposal: ProposedViewSize(width: min(bounds.width, ideal.width), height: nil))
        }
    }
}

private struct NewsCheckCommands: View {
    @ObservedObject var model: WardModel
    let item: ThreatArticle
    var expanded = false
    @State private var command = ""
    @State private var issue = ""
    @State private var copied = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if !expanded { Label("Check commands", systemImage: "terminal").font(.headline) }
            if !command.isEmpty {
                Text("Ward refreshes installed software, compares versions and runs the reviewed observations inside this command. Nothing is changed.")
                    .font(expanded ? .callout : .caption).foregroundStyle(.secondary)
                if expanded {
                    ForEach(Array((model.threatPublication?.recipe(item)?.checks ?? []).enumerated()), id: \.offset) { _, check in
                        VStack(alignment: .leading, spacing: 4) {
                            Label(ThreatCheckEvent.title(check.kind), systemImage: "checkmark.shield").font(.callout.weight(.medium))
                            if let path = check.path { Text("Reads: " + path).font(.caption.monospaced()).foregroundStyle(.secondary) }
                            ForEach(Array((check.locations ?? []).enumerated()),id: \.offset) { _,location in
                                Text(location.root + " / " + location.path).font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                            }
                        }
                    }
                }
                commandRow("Ward check", command)
            }
            ForEach(Array((item.manual_checks ?? []).enumerated()), id: \.offset) { _, check in
                commandRow(check.label, check.command)
            }
            if !issue.isEmpty { Text(issue).font(.caption).foregroundStyle(.secondary) }
        }.padding(16).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 16)
            .task(id: item.id + (model.activeFeed?.uuidString ?? "")) {
                command = ""; issue = ""
                guard model.threatPublication?.supportsCheck(item) == true else { return }
                do { command = try model.threatCommandPreview(item) }
                catch { issue = "The check command is unavailable until a database source is selected." }
            }
    }
    private func commandRow(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(title).font(.caption.weight(.semibold))
                Spacer()
                Button(copied == value ? "Copied" : "Copy", systemImage: copied == value ? "checkmark" : "doc.on.doc") {
                    NSPasteboard.general.clearContents(); NSPasteboard.general.setString(value, forType: .string); copied = value
                }.wardGlassButton().wardPointer()
            }
            if expanded {
                Text(value).font(.system(size: 13, design: .monospaced)).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true).frame(maxWidth: .infinity, alignment: .leading)
            } else {
                ScrollView(.horizontal) {
                    Text(value).font(.system(size: 12, design: .monospaced)).textSelection(.enabled).fixedSize().padding(.bottom, 8)
                }.scrollIndicators(.visible)
            }
        }.padding(10).background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 10))
    }
}
