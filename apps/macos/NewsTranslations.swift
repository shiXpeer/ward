import SwiftUI
import CryptoKit

// News language is independent from interface language and diagnostic evidence.
enum NewsLanguage: String, CaseIterable, Identifiable {
    case system, original, ru, uk, pl, en, de, fr, es, it, pt, ja, zh
    var id: String { rawValue }
    var title: String {
        switch self {
        case .system: return "System language"
        case .original: return "Original"
        case .ru: return "Русский"
        case .uk: return "Українська"
        case .pl: return "Polski"
        case .en: return "English"
        case .de: return "Deutsch"
        case .fr: return "Français"
        case .es: return "Español"
        case .it: return "Italiano"
        case .pt: return "Português"
        case .ja: return "日本語"
        case .zh: return "中文"
        }
    }
    static let preferenceKey = "ward.news.language.v1"
    static func target(_ preference: String) -> String {
        let language = Self(rawValue: preference) ?? .system
        if language != .system { return language.rawValue }
        let code = Locale.preferredLanguages.first?.split(separator: "-").first.map(String.init) ?? "en"
        return Self(rawValue: code) != nil ? code : "original"
    }
}
struct NewsTranslatedStory: Decodable {
    let source, id, fingerprint, headline, dek, summary, advice: String
    func matches(_ item: ThreatArticle) -> Bool { source == item.source && id == item.idValue && fingerprint == Self.fingerprint(item) }
    static func fingerprint(_ item: ThreatArticle) -> String {
        let text = [item.headline ?? "", item.dek ?? "", item.summary ?? "", item.advice ?? ""].joined(separator: "\0")
        return SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
    func applying(to item: ThreatArticle) -> ThreatArticle {
        guard matches(item) else { return item }
        var copy = item; copy.headline = headline; copy.dek = dek; copy.summary = summary; copy.advice = advice
        return copy
    }
}
struct NewsTranslatedDocument: Decodable {
    let purpose, language: String
    let version: Int
    var stories: [NewsTranslatedStory]?
    var source, id, article_sha256: String?
    var blocks: [NewsArticleDocument.Block]?
}
@MainActor enum NewsTranslationAssets {
    private static let cache: NSCache<NSString, NSData> = {
        let value = NSCache<NSString, NSData>(); value.countLimit = 64; value.totalCostLimit = 16 * 1024 * 1024; return value
    }()
    static func covers(_ document: NewsTranslatedDocument, stories: [ThreatArticle]) -> Bool {
        stories.allSatisfy { item in document.stories?.contains(where: { $0.matches(item) }) == true }
    }
    static func decode(_ data: Data, key: String, language: String) throws -> NewsTranslatedDocument {
        struct Envelope: Decodable { let payload, signature: Data }
        guard data.count <= 1024 * 1024, let publicData = Data(base64Encoded: key), publicData.count == 32 else { throw WardError("Invalid translation key.") }
        let envelope = try JSONDecoder().decode(Envelope.self, from: data)
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: publicData)
        guard publicKey.isValidSignature(envelope.signature, for: envelope.payload) else { throw WardError("Translation could not be verified.") }
        let document = try JSONDecoder().decode(NewsTranslatedDocument.self, from: envelope.payload)
        guard document.purpose == "ward.news-translation.v1", document.version == 1, document.language == language,
              (document.stories?.count ?? 0) <= 200, (document.blocks?.count ?? 0) <= 96 else { throw WardError("Unsupported translation.") }
        return document
    }
    static func requestURL(origin: URL, language: String, item: ThreatArticle? = nil) throws -> URL {
        guard origin.scheme == "https", origin.user == nil, origin.host != nil,
              NewsLanguage(rawValue: language) != nil, language != "system", language != "original" else { throw WardError("Invalid news language.") }
        var parts = URLComponents(url: origin.appendingPathComponent("v1/news-translations"), resolvingAgainstBaseURL: false)!
        parts.queryItems = [URLQueryItem(name: "lang", value: language)]
        if let item {
            guard let article = item.article else { throw WardError("Article text unavailable.") }
            parts.queryItems! += [URLQueryItem(name: "source", value: item.source), URLQueryItem(name: "id", value: item.idValue), URLQueryItem(name: "article", value: article.sha256)]
        }
        return parts.url!
    }
    static func load(language: String, beacon: Beacon?, key: String?, item: ThreatArticle? = nil, stories: [ThreatArticle] = []) async throws -> NewsTranslatedDocument {
        guard let beacon, let key, !key.isEmpty else { throw WardError("Translation unavailable for this source.") }
        let url = try requestURL(origin: Wire.origin(beacon.feed), language: language, item: item)
        let cacheID = (url.absoluteString + "\0" + key) as NSString
        if let saved = cache.object(forKey: cacheID), let document = try? decode(saved as Data, key: key, language: language),
           item != nil || covers(document, stories: stories) { return document }
        let session = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url, timeoutInterval: 90)
        request.setValue("shixpeer-ward", forHTTPHeaderField: "User-Agent")
        let (bytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.mimeType == "application/json" else { throw WardError("Translation unavailable. Original text is shown.") }
        var data = Data()
        for try await byte in bytes { guard data.count < 1024 * 1024 else { throw WardError("Translation exceeds limit.") }; data.append(byte) }
        let document = try decode(data, key: key, language: language)
        cache.setObject(data as NSData, forKey: cacheID, cost: data.count)
        return document
    }
}
