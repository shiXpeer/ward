import SwiftUI

// Presentation groups keep original articles/identities and never alter scanner
// evidence. An inventory match alone is not confirmed applicability/compromise.
enum ThreatDisposition: String {
    case review, action, clear, incomplete
    var title: String {
        switch self { case .review: return "Review recommended"; case .action: return "Action needed"; case .clear: return "Not found in this check"; case .incomplete: return "Could not fully check" }
    }
    var symbol: String {
        switch self { case .review: return "questionmark.shield"; case .action: return "exclamationmark.shield.fill"; case .clear: return "checkmark.shield.fill"; case .incomplete: return "exclamationmark.circle" }
    }
    var color: Color { self == .clear ? .green : self == .action ? .orange : self == .incomplete ? .orange : .indigo }
    var priority: Int { self == .action ? 0 : self == .incomplete ? 1 : self == .review ? 2 : 3 }
    static func classify(status: String?, current: Bool, otherDevices: Bool, coverageGaps: Int = 0) -> Self {
        guard current else { return .review }
        if coverageGaps > 0 && !["conditions_observed", "vulnerable_version", "indicators_observed"].contains(status ?? "") { return .incomplete }
        switch status {
        case "conditions_observed", "vulnerable_version", "indicators_observed": return .action
        case "condition_not_observed", "not_observed": return otherDevices ? .review : .clear
        case "failed", "inconclusive": return .incomplete
        default: return .review
        }
    }
}
struct ThreatCase: Identifiable {
    let id: String
    let articles: [ThreatArticle]
    let item: ThreatArticle
    let devices: [Device]
    let canCheck: Bool
    let receipt: ThreatDiagnosticResult?
    let current: Bool
    var related: Bool { !devices.isEmpty }
    var disposition: ThreatDisposition { ThreatDisposition.classify(status: receipt?.status, current: current, otherDevices: devices.contains { $0.id != "local" }, coverageGaps: receipt?.coverage_gaps ?? 0) }
    var needsAttention: Bool { related && disposition != .clear }
    var explanation: String {
        if current, let receipt {
            if receipt.coverage_gaps > 0 && !["conditions_observed", "vulnerable_version", "indicators_observed"].contains(receipt.status) { return "Some software could not be checked. Review the details." }
            if ["condition_not_observed", "not_observed"].contains(receipt.status), devices.contains(where: { $0.id != "local" }) {
                return "Not found on this Mac. Other devices still need review."
            }
            return receipt.plainSummary
        }
        if receipt != nil { return "The earlier check is out of date. Review this issue again." }
        if canCheck { return related ? "Software matches your reports. Check whether this issue applies." : "Ward can safely check this Mac for the reported issue." }
        return "Software matches your reports. Applicability has not been confirmed."
    }
}
enum ThreatOverview {
    static func scopedMatch(_ item: ThreatArticle, report: Report) -> Bool {
        item.related(to: report)
    }
    static func groupKey(_ item: ThreatArticle) -> String {
        let cves = item.identities.filter { $0.range(of: "^CVE-[0-9]{4}-[0-9]{4,}$", options: .regularExpression) != nil }.sorted()
        // Attacks/breaches involving the same CVE are separate incidents.
        if item.kind == "vulnerability", !cves.isEmpty { return "cve:" + cves.joined(separator: ",") }
        return "article:" + item.id
    }
    static func groups(_ articles: [ThreatArticle]) -> [[ThreatArticle]] {
        var order: [String] = []; var grouped: [String: [ThreatArticle]] = [:]
        for article in articles { let key = groupKey(article); if grouped[key] == nil { order.append(key) }; grouped[key, default: []].append(article) }
        return order.compactMap { grouped[$0] }
    }
    static func build(articles: [ThreatArticle], publication: ThreatPublication?, devices: [Device], results: [ThreatDiagnosticResult], now: Date = Date()) -> [ThreatCase] {
        let index = ThreatEvidenceIndex(devices: devices)
        let candidates = articles.filter { item in
            let observed = !index.observations(for: item).isEmpty
            let related = observed || devices.contains { scopedMatch(item, report: $0.report) }
            return item.kind == "vulnerability" || publication?.supportsCheck(item, now: now) == true || observed || (related && ["attack", "breach"].contains(item.kind ?? ""))
        }
        return groups(candidates).compactMap { articles in
            guard let item = articles.first(where: { publication?.supportsCheck($0, now: now) == true }) ?? articles.first else { return nil }
            var affected = devices.filter { device in articles.contains { article in scopedMatch(article, report: device.report) || index.observations(for: article).contains { $0.deviceID == device.id } } }
            let receipts = results.filter { r in articles.contains { $0.id == r.id } }
            let local = devices.first { $0.id == "local" }?.report
            let currentReceipts = receipts.filter { $0.isCurrent(publication: publication, report: local, now: now) }
            let receipt = currentReceipts.sorted { ThreatDisposition.classify(status: $0.status, current: true, otherDevices: false, coverageGaps: $0.coverage_gaps).priority < ThreatDisposition.classify(status: $1.status, current: true, otherDevices: false, coverageGaps: $1.coverage_gaps).priority }.first ?? receipts.first
            if let receipt, receipt.isCurrent(publication: publication, report: local, now: now),
               ["vulnerable_version", "indicators_observed"].contains(receipt.status),
               !affected.contains(where: { $0.id == "local" }), let device = devices.first(where: { $0.id == "local" }) {
                affected.append(device)
            }
            return ThreatCase(id: groupKey(item), articles: articles, item: item, devices: affected, canCheck: publication?.supportsCheck(item, now: now) == true,
                              receipt: receipt, current: receipt.map { $0.isCurrent(publication: publication, report: local, now: now) } ?? false)
        }.sorted { if $0.disposition.priority != $1.disposition.priority { return $0.disposition.priority < $1.disposition.priority }; return ($0.item.published ?? "") > ($1.item.published ?? "") }
    }
}
extension WardModel {
    var threatCases: [ThreatCase] {
        ThreatOverview.build(articles: (threatPublication?.catalog?.items ?? []).filter { $0.headline?.isEmpty == false }, publication: threatPublication,
                             devices: devices.filter { device in device.id == "local" || servers.contains(where: { $0.id == device.id }) }, results: diagnosticResults)
    }
    var threatAttentionCount: Int { threatCases.filter(\.needsAttention).count }
}
