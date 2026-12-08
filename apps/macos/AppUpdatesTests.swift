import Foundation
import UserNotifications
import CryptoKit
import zlib

@main struct AppUpdatesTests {
    static func deflate(_ data: Data) -> Data {
        var result = Data(count: Int(compressBound(uLong(data.count))))
        var count = uLongf(result.count)
        let status = result.withUnsafeMutableBytes { dest in
            data.withUnsafeBytes { source in
                compress(dest.bindMemory(to: Bytef.self).baseAddress!, &count, source.bindMemory(to: Bytef.self).baseAddress!, uLong(data.count))
            }
        }
        precondition(status == Z_OK); result.count = Int(count); return result
    }
    static func header(_ compressed: Int, _ expanded: Int) -> Data {
        var data = Data("xar!".utf8)
        func append(_ number: UInt64, _ size: Int) { for index in (0..<size).reversed() { data.append(UInt8(truncatingIfNeeded: number >> (index * 8))) } }
        append(28,2); append(1,2); append(UInt64(compressed),8); append(UInt64(expanded),8); append(0,4)
        return data
    }
    @MainActor static func main() async throws {
        try await runProjectWatchTests()
        precondition(WardNotificationDestination.resolve(identifier: "legacy", title: "Updates available", userInfo: [:], action: UNNotificationDefaultActionIdentifier) == .applications)
        precondition(WardNotificationDestination.resolve(identifier: "new", title: "Localized title", userInfo: [WardNotificationDestination.key: "applications"], action: UNNotificationDefaultActionIdentifier)?.page == "local:applications")
        precondition(WardNotificationDestination.resolve(identifier: "new", title: "Updates available", userInfo: [:], action: UNNotificationDismissActionIdentifier) == nil)
        precondition(WardNotificationDestination.resolve(identifier: "new", title: "Unknown", userInfo: [WardNotificationDestination.key: "https://elsewhere.test"], action: UNNotificationDefaultActionIdentifier) == nil)
        precondition(WardNotificationDestination.resolve(identifier: "ward.self-update", title: "Ward", userInfo: [:], action: "ward.self-update.install") == .wardUpdate)
        var notificationInbox = WardNotificationInbox(); notificationInbox.enqueue(.applications)
        precondition(notificationInbox.take(ready: false) == nil && notificationInbox.pending == .applications)
        precondition(notificationInbox.take(ready: true) == .applications && notificationInbox.take(ready: true) == nil)
        print("PASS: update notification routes, legacy alerts, dismissals and cold-launch navigation queue")
        let reviewedStory = try JSONDecoder().decode(ThreatArticle.self, from: Data(#"{"source":"vendor","id":"review","publisher":"Fixture Vendor","content_origin":"ward_review"}"#.utf8))
        let sourceStory = try JSONDecoder().decode(ThreatArticle.self, from: Data(#"{"source":"vendor","id":"original","publisher":"Fixture Vendor"}"#.utf8))
        precondition(reviewedStory.isWardReview && reviewedStory.displayPublisher == "Ward · based on Fixture Vendor")
        precondition(!sourceStory.isWardReview && sourceStory.displayPublisher == "Fixture Vendor")
        print("PASS: Ward editorial reviews are distinguished from publisher articles")
        let articleJSON = Data(#"{"version":1,"source_url":"https://publisher.test/story","blocks":[{"kind":"paragraph","text":"Backend supplied article text."}]}"#.utf8)
        let articleHash = SHA256.hash(data: articleJSON).map { String(format: "%02x", $0) }.joined()
        let articleDescriptor = NewsArticleDescriptor(name: "news-article-" + articleHash + ".json", sha256: articleHash, source_url: "https://publisher.test/story", bytes: articleJSON.count)
        let articleURL = try NewsArticleAssets.requestURL(articleDescriptor, origin: URL(string: "https://ward.example.test")!)
        precondition(articleURL.host == "ward.example.test" && !articleURL.absoluteString.contains("publisher.test"))
        let decodedArticle = try NewsArticleDocument.decode(articleJSON, descriptor: articleDescriptor)
        precondition(decodedArticle.blocks.count == 1)
        let tamperedArticle = Data(articleJSON.dropLast())
        do { _ = try NewsArticleDocument.decode(tamperedArticle, descriptor: articleDescriptor); preconditionFailure("tampered article accepted") } catch {}
        let invalidArticle = NewsArticleDescriptor(name: "../../source.html", sha256: articleHash, source_url: "https://publisher.test/story", bytes: articleJSON.count)
        do { _ = try NewsArticleAssets.requestURL(invalidArticle, origin: URL(string: "https://ward.example.test")!); preconditionFailure("publisher URL/path accepted") } catch {}
        print("PASS: article requests target only Ward assets, ignore publisher URLs and reject tampered text")

        let translationKey = Curve25519.Signing.PrivateKey()
        let translationPayload = try JSONSerialization.data(withJSONObject: ["purpose": "ward.news-translation.v1", "version": 1, "language": "ru", "stories": []] as [String: Any])
        let translationSignature = try translationKey.signature(for: translationPayload)
        let translationEnvelope = try JSONSerialization.data(withJSONObject: ["payload": translationPayload.base64EncodedString(), "signature": translationSignature.base64EncodedString()])
        let translated = try NewsTranslationAssets.decode(translationEnvelope, key: translationKey.publicKey.rawRepresentation.base64EncodedString(), language: "ru")
        precondition(translated.language == "ru" && NewsLanguage.target("ru") == "ru" && NewsLanguage.target("original") == "original")
        do { _ = try NewsTranslationAssets.decode(translationEnvelope, key: translationKey.publicKey.rawRepresentation.base64EncodedString(), language: "de"); preconditionFailure("cross-language translation accepted") } catch {}
        do { _ = try NewsTranslationAssets.decode(translationEnvelope, key: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation.base64EncodedString(), language: "ru"); preconditionFailure("untrusted translation key accepted") } catch {}
        let translationURL = try NewsTranslationAssets.requestURL(origin: URL(string: "https://ward.example.test")!, language: "ru")
        precondition(translationURL.host == "ward.example.test" && translationURL.path == "/v1/news-translations")
        print("PASS: signed translations bind language and backend origin; untrusted keys and wrong languages are rejected")

        let newsArguments = NewsRefreshArguments.make(state: URL(fileURLWithPath: "/tmp/news-fixture"),
            manifest: URL(string: "https://example.test/v1/manifest.json")!, trustedKey: "/tmp/feed.pub", caFile: "/tmp/ca.crt")
        precondition(newsArguments.prefix(2) == ["threats", "-refresh-news"])
        precondition(newsArguments[newsArguments.firstIndex(of: "-feed-url")! + 1] == "https://example.test/v1/manifest.json")
        precondition(newsArguments[newsArguments.firstIndex(of: "-ca-file")! + 1] == "/tmp/ca.crt")
        precondition(!newsArguments.contains("update") && !newsArguments.contains("scan"))
        print("PASS: news refresh passes the feed URL, trust and private CA without a database-update command")
        let newsRecord = AppUpdateRecord(text: "", newer: true, canInstall: false, reported: "2.0", installed: "1.0")
        precondition(NewsSoftwareVersionPolicy.status(installed: "1.0", record: newsRecord, fresh: true) == .update)
        precondition(NewsSoftwareVersionPolicy.status(installed: "2.0", record: newsRecord, fresh: true) == .current)
        precondition(NewsSoftwareVersionPolicy.status(installed: "3.0", record: newsRecord, fresh: true) == .current)
        precondition(NewsSoftwareVersionPolicy.status(installed: "1.0", record: newsRecord, fresh: false) == .stale)
        precondition(NewsSoftwareVersionPolicy.status(installed: "1.0", record: nil, fresh: true) == .unknown)
        let failedNewsRecord = AppUpdateRecord(text: "Check failed", newer: false, canInstall: false, reported: "", installed: "1.0")
        precondition(NewsSoftwareVersionPolicy.status(installed: "1.0", record: failedNewsRecord, fresh: true) == .unknown)
        print("PASS: news version status compares live versions and never labels stale or failed checks current")
        let installableNewsRecord = AppUpdateRecord(text: "", newer: true, canInstall: true, reported: "2.0", installed: "1.0")
        precondition(NewsSoftwareVersionPolicy.canUpdate(installed: "1.0", record: installableNewsRecord, fresh: true, isLocal: true, isWard: false))
        precondition(!NewsSoftwareVersionPolicy.canUpdate(installed: "2.0", record: installableNewsRecord, fresh: true, isLocal: true, isWard: false))
        precondition(!NewsSoftwareVersionPolicy.canUpdate(installed: "1.0", record: installableNewsRecord, fresh: false, isLocal: true, isWard: false))
        precondition(!NewsSoftwareVersionPolicy.canUpdate(installed: "1.0", record: installableNewsRecord, fresh: true, isLocal: false, isWard: false))
        precondition(!NewsSoftwareVersionPolicy.canUpdate(installed: "1.0", record: newsRecord, fresh: true, isLocal: true, isWard: false))
        precondition(!NewsSoftwareVersionPolicy.canUpdate(installed: "1.0", record: installableNewsRecord, fresh: true, isLocal: true, isWard: true))
        print("PASS: news Update eligibility rejects stale, unsupported, current, remote and self-update requests")
        func threatFinding(_ id: String, source: String, aliases: [String] = [], status: String = "affected") -> Report.Finding {
            Report.Finding(component: "fixture", installed_version: "1.0", severity: "HIGH", status: status,
                id: id, reason: "version evidence", recommendation: nil, origin: "fixture", fixed_versions: nil,
                aliases: aliases, references: nil, summary: nil, source: source, ecosystem: nil,
                known_exploited: nil, epss: nil, evidence: nil)
        }
        let threat = ThreatArticle(source: "vendor", idValue: "ADVISORY-1", aliases: ["CVE-2026-1234"],
                                   summary: "Fixture", severity: "HIGH", modified: nil, known_exploited: true, references: nil)
        precondition(ThreatAssessment.matches(threat, finding: threatFinding("ADVISORY-1", source: "vendor")))
        precondition(ThreatAssessment.matches(threat, finding: threatFinding("CVE-2026-1234", source: "other")))
        precondition(!ThreatAssessment.matches(threat, finding: threatFinding("ADVISORY-1", source: "other")))
        precondition(!ThreatAssessment.matches(threat, finding: threatFinding("CVE-2026-1234", source: "other", status: "not_affected")))
        precondition(!ThreatAssessment.matches(threat, finding: threatFinding("CVE-2026-12345", source: "other")))
        precondition(ThreatPublication.date("2026-12-02T10:00:00.123456789Z") != nil)
        precondition(ThreatPublication.date("2026-12-02T10:00:00Z") != nil)
        precondition(ThreatPublication.date("invalid") == nil)
        let threatReportData = try JSONSerialization.data(withJSONObject: [
            "format_version": 1, "generated_at": "2026-12-02T10:00:00Z", "status": "partial",
            "confirmed": 1, "requires_review": 0, "coverage": [],
            "inventory": ["host": [:], "packages": [], "applications": []],
            "findings": [["id": "ADVISORY-1", "aliases": ["CVE-2026-1234"], "source": "vendor",
                          "component": "fixture", "installed_version": "1.0", "severity": "HIGH",
                          "status": "affected", "reason": "version evidence", "known_exploited": true]]
        ])
        let threatDevice = Device(id: "fixture-device", name: "Fixture", report: try Wire.decode(threatReportData))
        let evidenceIndex = ThreatEvidenceIndex(devices: [threatDevice])
        let linked = evidenceIndex.observations(for: threat)
        precondition(linked.count == 1 && !evidenceIndex.truncated)
        precondition(linked[0].versionMatches && linked[0].applicability == .unknown && linked[0].exposure == .unknown)
        precondition(linked[0].compromise == .unsupported, "Known exploitation elsewhere is not local compromise")
        precondition(ThreatEvidenceIndex(devices: []).observations(for: threat).isEmpty)
        let unrelatedThreat = ThreatArticle(source: "other", idValue: "ADVISORY-1", aliases: nil, summary: nil,
                                           severity: nil, modified: nil, known_exploited: nil, references: nil)
        precondition(evidenceIndex.observations(for: unrelatedThreat).isEmpty)

        print("PASS: threat associations require source identity or explicit CVE aliases; unrelated IDs and not-affected rules stay separate")
        let keg = "Would remove: /opt/homebrew/Cellar/krb5/1.22.2_2 (163 files, 5.2MB)"
        let cache = "Would remove: /Users/fixture/Library/Caches/Homebrew/krb5--1.22.2_2 (1.3MB)"
        let manifest = "Would remove: /Users/fixture/Library/Caches/Homebrew/krb5_bottle_manifest--1.22.2_2 (37.5KB)"
        func safe(_ lines: Set<String>) -> Bool {
            safeHomebrewCleanupPlan(lines, prefix: "/opt/homebrew", formula: "krb5", version: "1.22.2_2", home: "/Users/fixture")
        }
        precondition(safe([keg]) && safe([keg, cache, manifest]))
        precondition(!safe([cache, manifest]) && !safe([]))
        for extra in ["Would remove: /opt/homebrew/Cellar/krb5/1.22.2", "Would remove: /tmp/unrelated",
                      "Would remove: /Users/fixture/Library/Caches/Homebrew/ffmpeg--1.22.2_2",
                      "Would remove: [too many entries]", "Would remove: /opt/homebrew/Cellar/krb5/1.22.2_2/../1.22.2"] {
            precondition(!safe([keg, extra]))
        }
        let fixDirectory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: fixDirectory) }
        let fixFile = fixDirectory.appendingPathComponent("result.json")
        let fixAction = HomebrewAction(executable: "/opt/homebrew/bin/brew", formula: "krb5", olderCopy: true,
                                      version: "1.22.2_2", alreadyChanged: false)
        let interrupted = LastFixRun(actions: [fixAction], outcomes: [], log: "started", versions: ["Not verified"])
        try interrupted.save(to: fixFile)
        let recovered = LastFixRun.load(from: fixFile)!
        precondition(recovered.actions.count == 1 && recovered.outcomes.count == 1)
        if case .failed = recovered.outcomes[0] {} else { preconditionFailure("Interrupted run must not be successful") }
        let permissions = try FileManager.default.attributesOfItem(atPath: fixFile.path)[.posixPermissions] as! NSNumber
        precondition(permissions.intValue == 0o600)
        let complete = LastFixRun(actions: [fixAction], outcomes: [.noUpgrade("No newer build")], log: "kept", versions: ["Unchanged"])
        try complete.save(to: fixFile)
        if case .noUpgrade(let detail) = LastFixRun.load(from: fixFile)!.outcomes[0] {
            precondition(detail == "No newer build")
        } else { preconditionFailure("Lost result") }
        try Data("invalid".utf8).write(to: fixFile)
        precondition(LastFixRun.load(from: fixFile) == nil)
        print("PASS: formula-scoped cleanup rejects unrelated removals; bounded Fix history preserves errors and interrupted runs")
        let diagnosticTime = Date()
        let diagnosticResult = ThreatDiagnosticResult(version: 1, source: "vendor", advisory_id: "CVE-2026-1234",
            publication_revision: 42, started_at: diagnosticTime.ISO8601Format(), finished_at: diagnosticTime.ISO8601Format(),
            status: "needs_review", summary: "fixture", matches: 1, review: 0, coverage_gaps: 2,
            recipe_id: nil, recipe_revision: nil, evidence: [], compromise: "not_checked", components: nil, omitted_matches: nil)
        let diagnosticPublication = ThreatPublication(revision: 42, created_at: diagnosticTime.ISO8601Format(),
            expires_at: diagnosticTime.addingTimeInterval(3600).ISO8601Format(), catalog: nil, diagnostics: nil)
        precondition(diagnosticResult.isCurrent(publication: diagnosticPublication, report: nil))
        precondition(!diagnosticResult.isCurrent(publication: ThreatPublication(revision: 43, created_at: diagnosticTime.ISO8601Format(),
            expires_at: diagnosticTime.addingTimeInterval(3600).ISO8601Format(), catalog: nil, diagnostics: nil), report: nil))
        precondition(!diagnosticResult.isCurrent(publication: diagnosticPublication, report: nil, now: diagnosticTime.addingTimeInterval(90000)))
        var diagnosticJSON = try JSONSerialization.jsonObject(with: JSONEncoder().encode(diagnosticResult)) as! [String: Any]
        diagnosticJSON["components"] = [["component": "fixture", "version": "1.0", "origin": "fixture", "status": "affected"]]
        let withComponents = try JSONDecoder().decode(ThreatDiagnosticResult.self, from: JSONSerialization.data(withJSONObject: diagnosticJSON))
        var rescannedJSON = try JSONSerialization.jsonObject(with: threatReportData) as! [String: Any]
        rescannedJSON["generated_at"] = diagnosticTime.addingTimeInterval(1).ISO8601Format()
        rescannedJSON["components"] = [["name": "fixture", "version": "1.0", "origin": "fixture", "result": "AFFECTED"]]
        let sameVersionReport = try Wire.decode(JSONSerialization.data(withJSONObject: rescannedJSON))
        precondition(withComponents.isCurrent(publication: diagnosticPublication, report: sameVersionReport))
        rescannedJSON["components"] = [["name": "fixture", "version": "2.0", "origin": "fixture", "result": "NO_MATCH_IN_AVAILABLE_RULES"]]
        let changedVersionReport = try Wire.decode(JSONSerialization.data(withJSONObject: rescannedJSON))
        precondition(!withComponents.isCurrent(publication: diagnosticPublication, report: changedVersionReport))
        let roundTrip = try JSONDecoder().decode(ThreatDiagnosticResult.self, from: JSONEncoder().encode(diagnosticResult))
        precondition(roundTrip.title == "Needs review" && roundTrip.compromise == "not_checked")
        print("PASS: diagnostic result persistence, publication freshness and bounded conclusions remain independent of source severity")

        precondition(ThreatDisposition.classify(status: nil, current: false, otherDevices: false) == .review)
        precondition(ThreatDisposition.classify(status: "conditions_observed", current: true, otherDevices: false) == .action)
        precondition(ThreatDisposition.classify(status: "vulnerable_version", current: true, otherDevices: false) == .action)
        precondition(ThreatDisposition.classify(status: "indicators_observed", current: true, otherDevices: false, coverageGaps: 2) == .action)
        precondition(ThreatDisposition.classify(status: "needs_review", current: true, otherDevices: false) == .review)
        precondition(ThreatDisposition.classify(status: "not_observed", current: true, otherDevices: false) == .clear)
        precondition(ThreatDisposition.classify(status: "not_observed", current: true, otherDevices: true) == .review)
        precondition(ThreatDisposition.classify(status: "not_observed", current: true, otherDevices: false, coverageGaps: 1) == .incomplete)
        func groupedArticle(_ source: String, _ id: String, _ cves: [String], kind: String = "vulnerability") throws -> ThreatArticle {
            try JSONDecoder().decode(ThreatArticle.self, from: JSONSerialization.data(withJSONObject: ["source": source, "id": id, "aliases": cves, "kind": kind]))
        }
        let sameCVE = try [groupedArticle("a", "one", ["CVE-2026-1234"]), groupedArticle("b", "two", ["CVE-2026-1234"])]
        let grouped = ThreatOverview.groups(sameCVE + [try groupedArticle("c", "multi", ["CVE-2026-1234", "CVE-2026-2345"]), try groupedArticle("d", "attack", ["CVE-2026-1234"], kind: "attack")])
        precondition(grouped.count == 3 && grouped.first?.count == 2)
        var overviewArticle = threat; overviewArticle.kind = "vulnerability"
        let localThreatDevice = Device(id: "local", name: "This Mac", report: threatDevice.report)
        let cleanResult = ThreatDiagnosticResult(version: 1, source: threat.source, advisory_id: threat.idValue,
            publication_revision: 42, started_at: diagnosticTime.ISO8601Format(), finished_at: diagnosticTime.ISO8601Format(),
            status: "not_observed", summary: "Fixture", matches: 0, review: 0, coverage_gaps: 0,
            recipe_id: nil, recipe_revision: nil, evidence: [], compromise: "not_checked", components: nil, omitted_matches: nil)
        let cleanCases = ThreatOverview.build(articles: [overviewArticle], publication: diagnosticPublication, devices: [localThreatDevice], results: [cleanResult])
        precondition(cleanCases.count == 1 && cleanCases[0].disposition == .clear && !cleanCases[0].needsAttention)
        let multiDeviceCases = ThreatOverview.build(articles: [overviewArticle], publication: diagnosticPublication, devices: [localThreatDevice, threatDevice], results: [cleanResult])
        precondition(multiDeviceCases[0].needsAttention && multiDeviceCases[0].disposition == .review)
        let staleCases = ThreatOverview.build(articles: [overviewArticle], publication: diagnosticPublication, devices: [localThreatDevice], results: [cleanResult], now: diagnosticTime.addingTimeInterval(90000))
        precondition(staleCases[0].needsAttention && staleCases[0].disposition == .review)

        let familyTag = try JSONDecoder().decode(ThreatArticle.self, from: Data(#"{"source":"fixture","id":"family","kind":"vulnerability","products":[{"id":"family","name":"Software family","kind":"application","subjects":[{"kind":"application_prefix","value":"org.example."}]}]}"#.utf8))
        var familyReportJSON = try JSONSerialization.jsonObject(with: threatReportData) as! [String: Any]
        familyReportJSON["inventory"] = ["host": [:], "packages": [], "applications": [["name": "Fixture editor", "identifier": "org.example.editor", "version": "1.0", "version_kind": "marketing"]]]
        let familyReport: Report = try Wire.decode(JSONSerialization.data(withJSONObject: familyReportJSON))
        let familyDevice = Device(id: "local", name: "Fixture", report: familyReport)
        let noFamilyCases = ThreatOverview.build(articles: [familyTag], publication: diagnosticPublication, devices: [familyDevice], results: [])
        precondition(noFamilyCases.count == 1 && !noFamilyCases[0].related && familyTag.presentProducts(devices: [familyDevice]).isEmpty)
        var explicitFamily = familyTag; explicitFamily.subjects = [ThreatArticle.Subject(kind: "application_prefix", value: "org.example.")]
        precondition(explicitFamily.related(to: familyReport))

        print("PASS: exact-CVE threat grouping, distinct incidents, incomplete/stale checks and per-device attention counts")

        let availablePolicy = NewsDiagnosticPolicy(version: 1, recipes: [NewsDiagnosticPolicy.Recipe(source: threat.source,
            advisory_ids: [threat.idValue], platforms: ["darwin"])])
        let checkableNews = ThreatPublication(revision: 42, created_at: diagnosticTime.ISO8601Format(),
            expires_at: diagnosticTime.addingTimeInterval(3600).ISO8601Format(), catalog: nil, diagnostics: availablePolicy)
        precondition(checkableNews.supportsCheck(threat))
        precondition(!checkableNews.supportsCheck(unrelatedThreat))
        precondition(!checkableNews.supportsCheck(threat, platform: "linux"))
        precondition(!checkableNews.supportsCheck(threat, now: diagnosticTime.addingTimeInterval(7200)))
        precondition(!diagnosticPublication.supportsCheck(threat))
        let editorial = try JSONDecoder().decode(ThreatArticle.self, from: Data("""
        {"source":"fixture-news","id":"story","headline":"A plain headline","dek":"A short explanation","kind":"breach","publisher":"Fixture","published":"2026-12-01T00:00:00Z","subjects":[{"kind":"application_prefix","value":"com.fixture."}],"manual_checks":[{"label":"Version","command":"fixture --version"}]}
        """.utf8))
        precondition(editorial.headline == "A plain headline" && editorial.dek == "A short explanation")
        precondition(editorial.categoryTitle == "Data breach")
        precondition(editorial.manual_checks?.first?.command == "fixture --version")
        precondition(!editorial.related(to: threatDevice.report))
        precondition(!checkableNews.supportsCheck(editorial), "A manual command must not create an automatic check")
        var relatedReportJSON = try JSONSerialization.jsonObject(with: threatReportData) as! [String: Any]
        var relatedInventory = relatedReportJSON["inventory"] as! [String: Any]
        relatedInventory["applications"] = [["identifier": "com.fixture.Editor", "name": "Anything", "version": "1.0"]]
        relatedReportJSON["inventory"] = relatedInventory
        let relatedReport: Report = try Wire.decode(JSONSerialization.data(withJSONObject: relatedReportJSON))
        precondition(editorial.related(to: relatedReport), "Relevance must use signed selectors, not device-specific names")
        let productNews = try JSONDecoder().decode(ThreatArticle.self, from: Data("""
        {"source":"fixture-news","id":"products","products":[{"name":"Fixture tools","kind":"application","subjects":[{"kind":"application_prefix","value":"com.fixture."}]}]}
        """.utf8))
        let localProductDevice = Device(id: "local", name: "Fixture Mac", report: relatedReport)
        precondition(productNews.productTargets.first?.name == "Fixture tools")
        precondition(productNews.presentProducts(devices: [localProductDevice]).isEmpty)
        precondition(productNews.presentProducts(devices: [threatDevice]).isEmpty)
        precondition(!productNews.related(to: relatedReport), "An inferred vendor-family tag must not imply this product is installed")
        precondition(!ThreatAssessment.matches(productNews, finding: threatFinding("CVE-2026-1234", source: "other")), "An editorial product tag cannot create a vulnerability match")
        print("PASS: signed product names, local application identities and editorial relevance stay separate from vulnerability evidence")
        print("PASS: editorial headlines, breach stories, exact local relevance and copy-only commands")
        print("PASS: news checks appear only for an unambiguous supported signed recipe, correct identity/platform and live publication")
        let liveStep = "{\"type\":\"step\",\"id\":\"inventory\",\"kind\":\"inventory\",\"status\":\"running\"}"
        let eventData = try JSONSerialization.data(withJSONObject: ["type": "result", "result": diagnosticJSON])
        let completedEvent = String(decoding: eventData, as: UTF8.self)
        var receivedSteps: [ThreatCheckEvent] = []
        let eventStream = try await diagnosticAgentJSON(URL(fileURLWithPath: "/usr/bin/printf"), arguments: ["%s\n", liveStep, completedEvent], event: { receivedSteps.append($0) })
        precondition(receivedSteps.count == 2 && receivedSteps.first?.status == "running")
        let eventResult = try ThreatCheckEvent.finalResult(eventStream)
        precondition(eventResult.source == diagnosticResult.source)
        do { _ = try ThreatCheckEvent.finalResult(Data(liveStep.utf8)); preconditionFailure("Partial check accepted as complete") } catch {}
        precondition(ThreatCheckEvent.outcome("absent") == "Risk condition not found")
        precondition(ThreatCheckEvent.outcome("present") == "Risk condition is present")
        print("PASS: live diagnostic events, explicit final result and no success for partial streams")
        let previewArguments = ThreatCheckCommand.arguments(source: "vendor", id: "CVE-2026-1234", options: ["-state", "/tmp/a b"])
        precondition(previewArguments == ["diagnose", "-diagnostic-events", "-source", "vendor", "-id", "CVE-2026-1234", "-state", "/tmp/a b"])
        let previewCommand = ThreatCheckCommand.shell(agent: "/Apps/Ward App/agent", arguments: previewArguments)
        precondition(previewCommand.hasPrefix("'/Apps/Ward App/agent' 'diagnose'"))
        precondition(previewCommand.hasSuffix("'-state' '/tmp/a b'"))
        print("PASS: displayed diagnostic command shares execution arguments and quotes paths with spaces")
        precondition(diagnosticResult.completed)
        var incompleteReceiptJSON = diagnosticJSON
        incompleteReceiptJSON["status"] = "failed"
        let incompleteReceipt = try JSONDecoder().decode(ThreatDiagnosticResult.self, from: JSONSerialization.data(withJSONObject: incompleteReceiptJSON))
        precondition(!incompleteReceipt.completed, "An interrupted check must not get a completed card border")
        incompleteReceiptJSON["status"] = "conditions_observed"
        let actionReceipt = try JSONDecoder().decode(ThreatDiagnosticResult.self, from: JSONSerialization.data(withJSONObject: incompleteReceiptJSON))
        precondition(actionReceipt.completed && actionReceipt.title == "Action recommended", "Completed is not a safety verdict")
        print("PASS: checked-card receipts distinguish completion, interruption and actionable findings")
        let workerStart = Date()
        do {
            _ = try await diagnosticAgentJSON(URL(fileURLWithPath: "/usr/bin/yes"), arguments: [], seconds: 2, limit: 64)
            preconditionFailure("Unbounded worker output accepted")
        } catch {}
        do {
            _ = try await diagnosticAgentJSON(URL(fileURLWithPath: "/bin/sleep"), arguments: ["5"], seconds: 1, limit: 64)
            preconditionFailure("Worker deadline ignored")
        } catch {}
        precondition(Date().timeIntervalSince(workerStart) < 4)
        print("PASS: diagnostic workers enforce output bounds and hard deadlines without invoking a shell")
        let sourceURL = URL(string: "https://updates.example/latest?channel=stable")!
        let metadata = try OfficialWardBackend.metadataRequest(sourceURL, range: "bytes=0-27")
        precondition(metadata.url?.host == "ward.shixpeer.com" && metadata.httpMethod == "POST")
        let requestBody = try JSONSerialization.jsonObject(with: metadata.httpBody!) as! [String: String]
        precondition(requestBody["url"] == sourceURL.absoluteString && requestBody["range"] == "bytes=0-27")
        precondition(metadata.value(forHTTPHeaderField: "Authorization") == nil && metadata.value(forHTTPHeaderField: "Cookie") == nil)
        for value in ["http://updates.example/latest", "https://user:secret@updates.example/latest", "https://updates.example/latest#fragment"] {
            do { _ = try OfficialWardBackend.metadataRequest(URL(string: value)!); fatalError("Invalid metadata destination") } catch {}
        }
        var query = BackendVersionQuery(bundle: "com.example.fixture")
        query.channel = "sparkle"; query.url = "https://feed.example/appcast.xml"
        let queryData = try JSONEncoder().encode(query)
        let queryObject = try JSONSerialization.jsonObject(with: queryData) as! [String: Any]
        precondition(queryObject["installed"] == nil && queryObject["hostname"] == nil && queryObject["device_id"] == nil)
        precondition(queryObject["bundle_id"] as? String == "com.example.fixture")
        let privacy = WardPreferences()
        precondition(privacy.anonymousUpdateFailures != true)
        print("PASS: version metadata routes to the Ward backend without forwarding credentials")
        let launch = LaunchChecks()
        var order: [LaunchChecks.Step] = []
        await launch.run(enabled: false, ready: { true }, perform: { order.append($0) })
        precondition(!launch.started && order.isEmpty)
        await launch.run(enabled: true, ready: { true }, perform: { step in order.append(step); await Task.yield() })
        precondition(order == [.database, .scan, .applications])
        await launch.run(enabled: true, ready: { true }, perform: { order.append($0) })
        precondition(order.count == 3, "Reopening a window must not repeat launch checks")
        let cancelledLaunch = LaunchChecks()
        await cancelledLaunch.run(enabled: true, ready: { false }, perform: { _ in fatalError("Started while not ready") })
        print("PASS: launch check order, disabled startup, once-only scheduling and readiness gating")
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let systemOutput = """
        Software Update Tool
        Finding available software
        Software Update found the following new or updated software:
        * Label: FixtureTools-2.0
            Title: Fixture Tools, Version: 2.0, Size: 123KiB, Recommended: YES,
        * Label: OS-27.1
            Title: macOS Fixture, Version: 27.1, Size: 456KiB, Recommended: YES, Action: restart,
        """
        let system = try SystemSoftwareUpdate.parse(systemOutput)
        precondition(system.count == 2 && system[0].title == "Fixture Tools" && system[0].version == "2.0")
        precondition(system[1].id == "system-software:OS-27.1")
        let noSystemUpdates = try SystemSoftwareUpdate.parse("No new software available.")
        precondition(noSystemUpdates.isEmpty)
        do { _ = try SystemSoftwareUpdate.parse("Finding available software"); fatalError("Incomplete response accepted") } catch {}
        do { _ = try SystemSoftwareUpdate.parse("* Label: Fixture-2\nTitle: Fixture, Version: , Size: 1KiB"); fatalError("Missing version accepted") } catch {}
        let systemRecord = AppUpdateRecord(text: "Available", newer: true, canInstall: false, reported: "2.0", installed: "")
        precondition(AppUpdateAlerts.pending([system[0].id: systemRecord], notified: [:]).count == 1)
        precondition(AppUpdateAlerts.pending([system[0].id: systemRecord], notified: [system[0].id: "2.0"]).isEmpty)
        print("PASS: native system update parsing, incomplete-response rejection and alert deduplication")
        precondition(system[1].requiresRestart && !system[0].requiresRestart)
        let oldSystemCache = try JSONDecoder().decode(SystemSoftwareUpdate.self, from: Data(#"{"label":"Fixture-1","title":"Fixture","version":"1"}"#.utf8))
        precondition(!oldSystemCache.requiresRestart && oldSystemCache.pendingRestart == nil)
        let downloading = SystemInstallProgress.latest("Downloading: 12.5%\rDownloading: 55.0%")!
        precondition(downloading.stage == "Downloading update…" && downloading.percent == 55)
        let installing = SystemInstallProgress.latest("Downloaded Fixture\nInstalling: 23.5%")!
        precondition(installing.stage == "Installing update…" && installing.percent == 23.5)
        precondition(installing.fraction > downloading.fraction)
        precondition(SystemInstallProgress.latest("Installing: 999%")?.percent == 100)
        precondition(SystemInstallProgress.latest("no progress here") == nil)
        try SystemUpdateInstaller.validate("Fixture Tools-2.0")
        for label in ["", "--all", "Fixture\n--restart", String(repeating: "x", count: 513)] {
            do { try SystemUpdateInstaller.validate(label); fatalError("Invalid label accepted") } catch {}
        }
        let installedSystem = try SystemUpdateInstaller.verify(system[0], exitCode: 0, output: "Done with Fixture Tools\nDone.", remaining: [])
        precondition(installedSystem == .installed)
        let preparedSystem = try SystemUpdateInstaller.verify(system[1], exitCode: 0, output: "Done with macOS Fixture. You must restart your computer.", remaining: [])
        precondition(preparedSystem == .restartRequired)
        do { _ = try SystemUpdateInstaller.verify(system[0], exitCode: 1, output: "Done with Fixture", remaining: []); fatalError("Failed exit accepted") } catch {}
        do { _ = try SystemUpdateInstaller.verify(system[0], exitCode: 0, output: "No updates are available.", remaining: []); fatalError("No-op accepted as installed") } catch {}
        do { _ = try SystemUpdateInstaller.verify(system[0], exitCode: 0, output: "Done with Fixture Tools", remaining: [system[0]]); fatalError("Still offered accepted") } catch {}
        precondition(SystemUpdateInstaller.failure("Failed to authenticate as volume owner").localizedDescription.contains("owner authorization"))
        precondition(!SystemUpdateInstaller.launchScript.contains("--restart"))
        precondition(!SystemUpdateInstaller.launchScript.contains("--all"))
        precondition(!SystemUpdateInstaller.launchScript.contains("--agree-to-license"))
        // Exercise the production launch/progress/exit-file shell protocol with
        // an unprivileged local fixture, never the real system updater.
        let fakeUpdater = root.appendingPathComponent("fake-softwareupdate")
        let argumentsFile = root.appendingPathComponent("native-arguments")
        let fakeBody = "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + ServerEnrollmentCommand.quote(argumentsFile.path) + "\nprintf 'Downloading: 50%%\\n'\nsleep 0.2\nprintf 'Installing: 100%%\\nDone with Fixture Tools\\n'\n"
        try Data(fakeBody.utf8).write(to: fakeUpdater)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fakeUpdater.path)
        let fixtureScript = SystemUpdateInstaller.launchScript
            .replacingOccurrences(of: "/usr/sbin/softwareupdate", with: ServerEnrollmentCommand.quote(fakeUpdater.path))
            .replacingOccurrences(of: "/Library/Application Support/.ward-system-update.XXXXXXXX", with: root.path + "/native.XXXXXXXX")
            .replacingOccurrences(of: "(/bin/sleep 600; /bin/rm -rf -- \"$work\") </dev/null >/dev/null 2>&1 &", with: ":")
        let labelWithShellText = "Fixture Tools; $(echo should-not-run)"
        let nativeRoot = try toolResult("/bin/sh", ["-c", fixtureScript, "fixture", labelWithShellText]).stdout
        let statusFile = URL(fileURLWithPath: nativeRoot).appendingPathComponent("status")
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: statusFile.path) { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        let exitStatus = try String(contentsOf: statusFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        precondition(exitStatus == "0")
        let nativeArguments = try String(contentsOf: argumentsFile, encoding: .utf8).split(separator: "\n").map(String.init)
        precondition(nativeArguments == ["--install", labelWithShellText, "--verbose"])
        let progressOutput = try String(contentsOf: URL(fileURLWithPath: nativeRoot).appendingPathComponent("output"), encoding: .utf8)
        precondition(SystemInstallProgress.latest(progressOutput)?.percent == 100)
        precondition(SystemUpdateInstaller.requiresOwner(system[1], appleSilicon: true))
        precondition(!SystemUpdateInstaller.requiresOwner(system[1], appleSilicon: false))
        for (account, password) in [("bad;name", "fixture"), ("fixture", ""), ("fixture", "line\nbreak")] {
            do { _ = try SystemOwnerCredential(username: account, password: password); fatalError("Invalid owner credential accepted") } catch {}
        }
        // Native FIFO -> anonymous stdin pipe -> fixture updater. This never
        // invokes the real software updater, privilege approval or a real secret.
        let ownerCapture = root.appendingPathComponent("owner-stdin")
        let ownerUpdater = root.appendingPathComponent("owner-updater")
        let ownerBody = "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + ServerEnrollmentCommand.quote(argumentsFile.path) + "\nIFS= read -r secret\nprintf '%s' \"$secret\" > " + ServerEnrollmentCommand.quote(ownerCapture.path) + "\nprintf 'Failed to authenticate\\n'\nexit 1\n"
        try Data(ownerBody.utf8).write(to: ownerUpdater)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: ownerUpdater.path)
        let ownerScript = fixtureScript.replacingOccurrences(of: ServerEnrollmentCommand.quote(fakeUpdater.path), with: ServerEnrollmentCommand.quote(ownerUpdater.path))
        let ownerRoot = try toolResult("/bin/sh", ["-c", ownerScript, "fixture", labelWithShellText, NSUserName(), String(getuid())]).stdout
        let credential = try SystemOwnerCredential(username: NSUserName(), password: "fixture only $ ; \\ spaces")
        try await credential.send(to: URL(fileURLWithPath: ownerRoot), directoryOwner: getuid())
        let ownerStatus = URL(fileURLWithPath: ownerRoot).appendingPathComponent("status")
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: ownerStatus.path) { break }
            try await Task.sleep(for: .milliseconds(50))
        }
        let delivered = try String(contentsOf: ownerCapture, encoding: .utf8)
        precondition(delivered == "fixture only $ ; \\ spaces")
        let ownerArgs = try String(contentsOf: argumentsFile, encoding: .utf8).split(separator: "\n").map(String.init)
        precondition(ownerArgs == ["--install", labelWithShellText, "--verbose", "--user", NSUserName(), "--stdinpass"])
        let ownerLog = try String(contentsOf: URL(fileURLWithPath: ownerRoot).appendingPathComponent("output"), encoding: .utf8)
        precondition(!ownerLog.contains(delivered) && !ownerArgs.contains(delivered))
        precondition(!FileManager.default.fileExists(atPath: URL(fileURLWithPath: ownerRoot).appendingPathComponent("credential").path))
        let ownerExit = try String(contentsOf: ownerStatus, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        precondition(ownerExit == "1")
        let regularRoot = root.appendingPathComponent("bad-channel")
        try FileManager.default.createDirectory(at: regularRoot, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try Data().write(to: regularRoot.appendingPathComponent("credential"))
        let invalidChannel = try SystemOwnerCredential(username: NSUserName(), password: "fixture")
        do { try await invalidChannel.send(to: regularRoot, directoryOwner: getuid()); fatalError("Regular credential file accepted") } catch {}
        print("PASS: owner credential FIFO, exact stdin delivery, credential-free arguments/logs, failure status and unsafe channel rejection")
        print("PASS: system installation staging, exact label arguments, streamed progress, failure/no-op rejection and restart result")

        let app = root.appendingPathComponent("Fixture.app")
        let contents = app.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: true)
        let plist = contents.appendingPathComponent("Info.plist")
        func writeVersion(_ version: String, id: String = "org.example.fixture") throws {
            try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": id, "CFBundleShortVersionString": version], format: .xml, options: 0).write(to: plist, options: .atomic)
        }
        try writeVersion("1.0")
        let pendingUpdate = AppUpdateRecord(text: "Newer 2.0", newer: true, canInstall: true, reported: "2.0", installed: "1.0")
        let beforeExternalUpdate = AppUpdateReconciliation.reconcile(pendingUpdate, installed: AppUpdateReconciliation.installedVersion(at: app))
        precondition(beforeExternalUpdate.newer && beforeExternalUpdate.canInstall)
        precondition(AppUpdateReconciliation.reconcile(pendingUpdate, installed: nil) == pendingUpdate, "A bundle being replaced must not be marked current")
        try writeVersion("2.0")
        let externallyUpdated = AppUpdateReconciliation.reconcile(pendingUpdate, installed: AppUpdateReconciliation.installedVersion(at: app))
        precondition(!externallyUpdated.newer && !externallyUpdated.canInstall && externallyUpdated.installed == "2.0")
        precondition(AppUpdateAlerts.pending(["fixture": externallyUpdated], notified: [:]).isEmpty)
        try writeVersion("3.0")
        let newerThanFeed = AppUpdateReconciliation.reconcile(pendingUpdate, installed: AppUpdateReconciliation.installedVersion(at: app))
        precondition(!newerThanFeed.newer && newerThanFeed.reported == "3.0")
        let downgraded = AppUpdateReconciliation.reconcile(externallyUpdated, installed: "1.5")
        precondition(downgraded.newer && !downgraded.canInstall, "A downgrade must not be hidden, and installation requires a fresh channel check")
        let changedScheme = AppUpdateReconciliation.reconcile(pendingUpdate, installed: "unknown-build")
        precondition(changedScheme.newer && !changedScheme.canInstall)
        try Data("incomplete replacement".utf8).write(to: plist)
        precondition(AppUpdateReconciliation.reconcile(pendingUpdate, installed: AppUpdateReconciliation.installedVersion(at: app)) == pendingUpdate)
        print("PASS: external update reconciliation, newer local versions, downgrade detection and interrupted replacement")
        try writeVersion("1.0")
        precondition(!AppUpdateLifecycle.matches(app, bundleID: "org.example.fixture", version: "2.0"))
        try writeVersion("2.0")
        precondition(AppUpdateLifecycle.matches(app, bundleID: "org.example.fixture", version: "2.0"))
        precondition(!AppUpdateLifecycle.matches(app, bundleID: "org.example.other", version: "2.0"))
        try Data("not a plist".utf8).write(to: plist)
        precondition(!AppUpdateLifecycle.matches(app, bundleID: "org.example.fixture", version: "2.0"))
        var polls = 0
        let exited = try await AppUpdateLifecycle.waitForExit([123], timeout: .seconds(1)) { _ in
            polls += 1; return polls < 3
        }
        precondition(exited && polls == 3, "Must re-query process liveness, not retain a snapshot")
        let blocked = try await AppUpdateLifecycle.waitForExit([123], timeout: .zero) { _ in true }
        precondition(!blocked, "A running app must block replacement")
        let notRunning = try await AppUpdateLifecycle.waitForExit([], timeout: .zero) { _ in true }
        precondition(notRunning)
        precondition(!AppUpdateLifecycle.isAlive(-1))
        precondition(AppUpdateLifecycle.progress(stage: "Downloading update…", bytes: 50, total: 100) == 0.35)
        precondition(AppUpdateLifecycle.progress(stage: "Replacing /Applications/Fixture.app", bytes: 0, total: 0) == 0.90)
        var focus = UpdateFocusPolicy(wardPID: 1, targetID: "com.example.fixture", originalPIDs: [2], ownsFocus: true)
        precondition(focus.shouldReturnToWard(bundleID: "com.example.fixture", pid: 3))
        precondition(!focus.shouldReturnToWard(bundleID: "com.example.other", pid: 4))
        precondition(!focus.shouldReturnToWard(bundleID: "com.example.fixture", pid: 3), "Do not override a user's switch away from Ward")
        precondition(!focus.shouldReturnToWard(bundleID: "com.shixpeer.ward", pid: 1))
        precondition(!focus.shouldReturnToWard(bundleID: "com.example.fixture", pid: 2), "Original app must be able to show save/quit dialogs")
        precondition(focus.shouldReturnToWard(bundleID: "com.example.fixture", pid: 3), "Return to Ward after the original process has quit")
        print("PASS: installed-version reconciliation, process exit polling/timeout, progress stages")
        let fixtureApp = URL(fileURLWithPath: ProcessInfo.processInfo.environment["WARD_TEST_LIFECYCLE_APP"]!)
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.activates = false
        configuration.createsNewApplicationInstance = true
        let first = try await NSWorkspace.shared.openApplication(at: fixtureApp, configuration: configuration)
        precondition(AppUpdateLifecycle.isAlive(first.processIdentifier))
        precondition(first.terminate())
        let closed = try await AppUpdateLifecycle.waitForExit([first.processIdentifier], timeout: .seconds(10))
        precondition(closed, "Fixture did not quit")
        let reopened = try await NSWorkspace.shared.openApplication(at: fixtureApp, configuration: configuration)
        precondition(AppUpdateLifecycle.isAlive(reopened.processIdentifier) && reopened.processIdentifier != first.processIdentifier)
        precondition(reopened.terminate())
        let closedAgain = try await AppUpdateLifecycle.waitForExit([reopened.processIdentifier], timeout: .seconds(10))
        precondition(closedAgain)
        print("PASS: real isolated app quit and reopen at its original bundle path")
        let archiveFixture = root.appendingPathComponent("archive-checksum")
        let archiveBytes = Data("signed-package-fixture".utf8)
        try archiveBytes.write(to: archiveFixture)
        let sha256 = SHA256.hash(data: archiveBytes).map { String(format: "%02x", $0) }.joined()
        let sha512 = Data(SHA512.hash(data: archiveBytes)).base64EncodedString()
        try verifyArchiveChecksum(archiveFixture, sha256: sha256, sha512: sha512)
        do { try verifyArchiveChecksum(archiveFixture, sha256: String(repeating: "0", count: 64)); fatalError("Checksum mismatch accepted") } catch {}
        do { try verifyArchiveChecksum(archiveFixture, sha512: "invalid"); fatalError("Invalid checksum accepted") } catch {}
        let yaml = "version: 2.0\npath: Fixture.zip\nsha512: " + sha512 + "\n"
        let package = try electronPackageMetadata(Data(yaml.utf8), feed: URL(string: "https://updates.example/latest.yml")!)
        precondition(package.sha512 == sha512 && package.url?.host == "updates.example")
        print("PASS: archive SHA-256/SHA-512 validation remains local and rejects mismatches")
        let executable = root.appendingPathComponent("Fixture")
        let mapping = #"const links={macos:"https://updates.example/app-intel.pkg",macos_m1:"https://updates.example/app-arm.pkg"}"#
        var binary = Data(repeating: 0, count: 1024 * 1024 - 20)
        binary.append(Data(mapping.utf8));try binary.write(to: executable)
        precondition(NativeInstallerUpdates.candidates(executable: executable, arm: true).map(\.lastPathComponent) == ["app-arm.pkg"])
        precondition(NativeInstallerUpdates.candidates(executable: executable, arm: false).map(\.lastPathComponent) == ["app-intel.pkg"])
        let info = Data(#"<?xml version="1.0"?><pkg-info version="999.0"><bundle id="org.example.fixture" CFBundleShortVersionString="3.4.5"/></pkg-info>"#.utf8)
        precondition(NativeInstallerUpdates.bundleVersion(info, id: "org.example.fixture") == "3.4.5")
        precondition(NativeInstallerUpdates.bundleVersion(info, id: "org.example.other") == nil)
        precondition(NativeInstallerUpdates.bundleVersion(Data(#"<!DOCTYPE x [<!ENTITY a "3.4.5">]><bundle id="org.example.fixture" CFBundleShortVersionString="&a;"/>"#.utf8), id: "org.example.fixture") == nil)
        let compressedInfo = deflate(info)
        let inflated = try NativeInstallerUpdates.inflate(compressedInfo, maximum: 262144)
        precondition(inflated == info)
        do { _ = try NativeInstallerUpdates.inflate(compressedInfo, maximum: 2); fatalError("Unbounded expansion") } catch {}
        let xml = Data(#"<xar><toc><file><name>Fixture.pkg</name><file><name>PackageInfo</name><name>PackageInfo</name><data><offset>123</offset><length>45</length><size>120</size><encoding style="application/x-gzip"/></data></file></file></toc></xar>"#.utf8)
        let compressed = deflate(xml)
        let (base, members) = try NativeInstallerUpdates.members(header: header(compressed.count, xml.count), toc: compressed)
        precondition(base == 28 + compressed.count && members.count == 1 && members[0].offset == 123)
        do { _ = try NativeInstallerUpdates.members(header: Data(repeating: 0, count: 28), toc: compressed); fatalError("Bad XAR accepted") } catch {}
        let record = AppUpdateRecord(text: "new", newer: true, canInstall: false, reported: "2.0", installed: "1.0")
        precondition(AppUpdateAlerts.pending(["fixture": record], notified: [:]).count == 1, "Discovery/cache must not count as notification")
        precondition(AppUpdateAlerts.pending(["fixture": record], notified: ["fixture":"2.0"]).isEmpty)
        precondition(AppUpdateAlerts.pending(["fixture": record], notified: ["fixture":"1.5"]).count == 1)
        print("PASS: binary platform links, boundary chunks, bundle identity, bounded XAR/deflate, XML rejection and notification deduplication")
    }
}
