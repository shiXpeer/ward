import SwiftUI
import AppKit
import CoreServices

struct WatchedProjectFolder: Codable, Identifiable {
    var id = UUID()
    var path: String
    var bookmark: Data
    let beaconID: UUID
    var enabled = true
    var result: ProjectInspectionResult?
    var issue: String?
    var name: String { URL(fileURLWithPath: path).lastPathComponent }
    func resolved() throws -> URL {
        guard bookmark.count <= 64 * 1024 else { throw WardError("Folder bookmark exceeds its limit.") }
        var stale = false
        let url = try URL(resolvingBookmarkData: bookmark, options: [.withoutUI, .withoutMounting], relativeTo: nil, bookmarkDataIsStale: &stale)
        guard url.isFileURL else { throw WardError("Only filesystem folders can be watched.") }
        return url.standardizedFileURL.resolvingSymlinksInPath()
    }
}

// A burst becomes one pending check. Changes received during a check create a
// second pending check, rather than being erased by completion of the first.
struct ProjectWatchQueue {
    struct Pending { let first: Date; var due: Date }
    private(set) var pending: [UUID: Pending] = [:]
    private var lastStarted: [UUID: Date] = [:]
    var debounce: TimeInterval = 3
    var maximumDelay: TimeInterval = 30
    var minimumInterval: TimeInterval = 30
    mutating func changed(_ id: UUID, now: Date = Date(), immediate: Bool = false) {
        let first = pending[id]?.first ?? now
        var due = immediate ? now : min(now.addingTimeInterval(debounce), first.addingTimeInterval(maximumDelay))
        if !immediate, let last = lastStarted[id] { due = max(due, last.addingTimeInterval(minimumInterval)) }
        pending[id] = Pending(first: first, due: due)
    }
    mutating func next(now: Date = Date(), eligible: Set<UUID>) -> UUID? {
        guard let id = pending.filter({ eligible.contains($0.key) && $0.value.due <= now })
            .min(by: { $0.value.due == $1.value.due ? $0.key.uuidString < $1.key.uuidString : $0.value.due < $1.value.due })?.key else { return nil }
        pending.removeValue(forKey: id); lastStarted[id] = now
        return id
    }
    mutating func remove(_ id: UUID) { pending.removeValue(forKey: id) }
}

struct ProjectWatchScope {
    let root: String
    let excluded: [String]
    let ignoredRoots: [String]
    var patterns: [String]? = nil
    func includes(_ rawPath: String, directory: Bool) -> Bool {
        // FSEvents can report /private/var while Foundation bookmarks use /var.
        let path = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        if ignoredRoots.contains(where: { path == $0 || path.hasPrefix($0 + "/") }) { return false }
        guard path == root || path.hasPrefix(root == "/" ? "/" : root + "/") else { return false }
        if path == root { return true }
        let relative = root == "/" ? String(path.dropFirst()) : String(path.dropFirst(root.count + 1))
        let parts = relative.split(separator: "/").map(String.init)
        if parts.contains(where: excluded.contains) { return false }
        if !directory, let patterns {
            return patterns.contains { relative.range(of: $0, options: .regularExpression) != nil }
        }
        return true
    }
}

private struct ProjectFileChange { let path: String; let flags: FSEventStreamEventFlags }
private final class ProjectEventBridge {
    let receive: @MainActor ([ProjectFileChange], Bool) -> Void
    init(_ receive: @escaping @MainActor ([ProjectFileChange], Bool) -> Void) { self.receive = receive }
}
// CF owns the callback context; there is no dangling pointer to the stream owner.
private final class ProjectDirectoryEvents {
    private var stream: FSEventStreamRef?
    @MainActor init(paths: [String], receive: @escaping @MainActor ([ProjectFileChange], Bool) -> Void) throws {
        let bridge = ProjectEventBridge(receive)
        var context = FSEventStreamContext(version: 0, info: Unmanaged.passUnretained(bridge).toOpaque(), retain: { value in
            guard let value else { return nil }
            return UnsafeRawPointer(Unmanaged<ProjectEventBridge>.fromOpaque(value).retain().toOpaque())
        }, release: { value in
            if let value { Unmanaged<ProjectEventBridge>.fromOpaque(value).release() }
        }, copyDescription: nil)
        let callback: FSEventStreamCallback = { _, info, count, rawPaths, flags, _ in
            guard let info else { return }
            let bridge = Unmanaged<ProjectEventBridge>.fromOpaque(info).takeUnretainedValue()
            let paths = unsafeBitCast(rawPaths, to: NSArray.self) as? [String] ?? []
            let length = min(count, paths.count, 1024)
            let changes = (0..<length).map { ProjectFileChange(path: paths[$0], flags: flags[$0]) }
            MainActor.assumeIsolated { bridge.receive(changes, count > length) }
        }
        let options = FSEventStreamCreateFlags(kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagWatchRoot | kFSEventStreamCreateFlagIgnoreSelf)
        guard let stream = FSEventStreamCreate(nil, callback, &context, paths as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 1, options) else { throw WardError("Could not observe folder changes.") }
        self.stream = stream
        FSEventStreamSetDispatchQueue(stream, DispatchQueue.main)
        guard FSEventStreamStart(stream) else { stop(); throw WardError("Folder observation could not start. Check folder access.") }
    }
    func stop() { if let stream { FSEventStreamStop(stream); FSEventStreamInvalidate(stream); FSEventStreamRelease(stream); self.stream = nil } }
    deinit { stop() }
}

@MainActor final class ProjectWatchController: ObservableObject {
    @Published private(set) var folders: [WatchedProjectFolder] = []
    @Published private(set) var runningID: UUID?
    @Published private(set) var pendingIDs = Set<UUID>()
    @Published private(set) var storageIssue = ""
    @Published private(set) var observationIssue = ""
    var issue: String { [storageIssue, observationIssue].filter { !$0.isEmpty }.joined(separator: " ") }
    private var loadFailed = false
    private let interval: Duration
    private let directory: URL
    private let ignoredRoots: [String]
    private var queue = ProjectWatchQueue()
    private var events: ProjectDirectoryEvents?
    private var scopes: [UUID: URL] = [:]
    private var missing = Set<UUID>()
    private var policies: [UUID: ProjectRulesInfo] = [:]
    private var nextRules = Date.distantPast
    private var nextRecovery = Date.distantPast
    private var changedPaths: [UUID: Set<String>] = [:]
    private var reconcileIDs = Set<UUID>()
    private(set) var runningChanges: [String]?
    private var timer: Task<Void, Never>?
    private var wakeObserver: NSObjectProtocol?
    private var ready: (() -> Bool)?
    private var rules: ((UUID) async throws -> ProjectRulesInfo)?
    private var inspect: ((URL, UUID) async throws -> ProjectInspectionResult)?
    private var cancel: (() -> Void)?
    private var notify: ((WatchedProjectFolder, Int) async -> Void)?
    private struct Store: Codable { let version: Int; let folders: [WatchedProjectFolder] }
    init(directory: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".shixpeer.ward/macos/project-watch"), ignoredRoots: [String]? = nil,
         debounce: TimeInterval = 3, minimumInterval: TimeInterval = 30, interval: Duration = .seconds(1)) {
        self.directory = directory
        self.interval = interval
        self.queue.debounce = debounce; self.queue.minimumInterval = minimumInterval
        self.ignoredRoots = (ignoredRoots ?? [FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".shixpeer.ward").path]).map { URL(fileURLWithPath: $0).standardizedFileURL.resolvingSymlinksInPath().path }
        let file = directory.appendingPathComponent("folders.json")
        if FileManager.default.fileExists(atPath: file.path) {
            do {
                let size = (try file.resourceValues(forKeys: [.fileSizeKey])).fileSize ?? 0
                guard size <= 32 * 1024 * 1024 else { throw WardError("Saved folder list exceeds its limit.") }
                let store = try JSONDecoder().decode(Store.self, from: Data(contentsOf: file))
                guard store.version == 1, store.folders.count <= 16,
                      Set(store.folders.map(\.id)).count == store.folders.count,
                      store.folders.allSatisfy({ $0.path.hasPrefix("/") && $0.path.count <= 4096 && $0.bookmark.count <= 64 * 1024 }) else { throw WardError("Saved folder list is invalid.") }
                folders = store.folders
            } catch { storageIssue = error.localizedDescription; loadFailed = true }
        }
    }
    func start(ready: @escaping () -> Bool, rules: @escaping (UUID) async throws -> ProjectRulesInfo,
               inspect: @escaping (URL, UUID) async throws -> ProjectInspectionResult, cancel: @escaping () -> Void,
               notify: @escaping (WatchedProjectFolder, Int) async -> Void) {
        guard timer == nil else { return }
        self.ready = ready; self.rules = rules; self.inspect = inspect; self.cancel = cancel; self.notify = notify
        reconnect()
        for folder in folders where folder.enabled { reconcileIDs.insert(folder.id); queue.changed(folder.id, immediate: true) }
        publishQueue()
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.checkAll() }
        }
        let tickInterval = interval
        timer = Task { [weak self] in
            while !Task.isCancelled {
                do { try await Task.sleep(for: tickInterval) } catch { return }
                guard let self else { return }
                await self.tick()
            }
        }
    }
    func stop() {
        timer?.cancel(); timer = nil; events?.stop(); events = nil
        if let wakeObserver { NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver); self.wakeObserver = nil }
        for url in scopes.values { url.stopAccessingSecurityScopedResource() }; scopes = [:]
        if runningID != nil { cancel?() }
    }
    deinit {
        timer?.cancel()
        if let wakeObserver { NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver) }
        for url in scopes.values { url.stopAccessingSecurityScopedResource() }
    }
    func add(_ selected: URL, beaconID: UUID) throws {
        guard !loadFailed else { throw WardError("Saved watched folders could not be loaded. The original file has been preserved.") }
        guard folders.count < 16 else { throw WardError("Up to 16 folders can be watched.") }
        let url = selected.standardizedFileURL.resolvingSymlinksInPath()
        guard url.isFileURL, (try url.resourceValues(forKeys: [.isDirectoryKey])).isDirectory == true else { throw WardError("Choose a folder.") }
        guard !ignoredRoots.contains(where: { url.path == $0 || url.path.hasPrefix($0 + "/") }) else { throw WardError("Ward's own state folder cannot be watched.") }
        guard !folders.contains(where: { $0.path == url.path }) else { throw WardError("This folder is already in the watch list.") }
        let bookmark = try url.bookmarkData(options: [.minimalBookmark], includingResourceValuesForKeys: nil, relativeTo: nil)
        guard bookmark.count <= 64 * 1024 else { throw WardError("Folder bookmark exceeds its limit.") }
        let folder = WatchedProjectFolder(path: url.path, bookmark: bookmark, beaconID: beaconID)
        folders.append(folder)
        do { try persist() } catch { folders.removeLast(); throw error }
        nextRules = .distantPast; reconnect(); reconcileIDs.insert(folder.id); queue.changed(folder.id, immediate: true); publishQueue()
    }
    func setEnabled(_ id: UUID, _ enabled: Bool) {
        guard let index = folders.firstIndex(where: { $0.id == id }) else { return }
        folders[index].enabled = enabled
        if !enabled { queue.remove(id); changedPaths.removeValue(forKey: id); reconcileIDs.remove(id); if runningID == id { cancel?() } }
        else { reconcileIDs.insert(id); queue.changed(id, immediate: true); nextRules = .distantPast }
        save(); reconnect(); publishQueue()
    }
    func remove(_ id: UUID) {
        if runningID == id { cancel?() }
        queue.remove(id); changedPaths.removeValue(forKey: id); reconcileIDs.remove(id); missing.remove(id); folders.removeAll { $0.id == id }
        save(); reconnect(); publishQueue()
    }
    func checkNow(_ id: UUID) { guard folders.contains(where: { $0.id == id && $0.enabled }) else { return }; reconcileIDs.insert(id); queue.changed(id, immediate: true); nextRules = .distantPast; publishQueue() }
    func refreshRulesSoon() { nextRules = .distantPast }
    private func checkAll() { for f in folders where f.enabled { reconcileIDs.insert(f.id); queue.changed(f.id, immediate: true) }; nextRules = .distantPast; publishQueue() }
    private func publishQueue() { let value = Set(queue.pending.keys); if value != pendingIDs { pendingIDs = value } }
    private func persist() throws {
        guard !loadFailed else { throw WardError("The original watched-folder file could not be loaded and will not be overwritten.") }
        let raw = try JSONEncoder().encode(Store(version: 1, folders: folders))
        guard raw.count <= 32 * 1024 * 1024 else { throw WardError("Saved folder results exceed their limit.") }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let file = directory.appendingPathComponent("folders.json")
        try raw.write(to: file, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
    private func save() { do { try persist(); storageIssue = "" } catch { storageIssue = "Could not save watched folders: " + error.localizedDescription } }
    private func reconnect() {
        events?.stop(); events = nil
        for url in scopes.values { url.stopAccessingSecurityScopedResource() }; scopes = [:]
        missing = []
        for index in folders.indices where folders[index].enabled {
            do {
                let url = try folders[index].resolved()
                guard (try url.resourceValues(forKeys: [.isDirectoryKey])).isDirectory == true else { throw WardError("Folder unavailable. Reconnect its disk or add it again.") }
                if url.startAccessingSecurityScopedResource() { scopes[folders[index].id] = url }
                if folders[index].path != url.path {
                    let bookmark = try url.bookmarkData(options: [.minimalBookmark], includingResourceValuesForKeys: nil, relativeTo: nil)
                    guard bookmark.count <= 64 * 1024 else { throw WardError("Folder bookmark exceeds its limit.") }
                    folders[index].bookmark = bookmark
                    folders[index].path = url.path
                }
            } catch { missing.insert(folders[index].id); folders[index].issue = "Folder unavailable. Reconnect its disk or add it again." }
        }
        let paths = folders.filter { $0.enabled && !missing.contains($0.id) }.map(\.path)
        guard !paths.isEmpty else { observationIssue = ""; return }
        do { events = try ProjectDirectoryEvents(paths: paths) { [weak self] changes, overflow in self?.changed(changes, overflow: overflow) }; observationIssue = "" }
        catch { observationIssue = error.localizedDescription }
    }
    private func changed(_ changes: [ProjectFileChange], overflow: Bool) {
        let rescanFlags = FSEventStreamEventFlags(kFSEventStreamEventFlagMustScanSubDirs | kFSEventStreamEventFlagUserDropped | kFSEventStreamEventFlagKernelDropped | kFSEventStreamEventFlagEventIdsWrapped)
        let rootChanged = changes.contains { $0.flags & FSEventStreamEventFlags(kFSEventStreamEventFlagRootChanged | kFSEventStreamEventFlagMount | kFSEventStreamEventFlagUnmount) != 0 }
        if rootChanged { reconnect(); save() }
        for folder in folders where folder.enabled {
            let scope = ProjectWatchScope(root: folder.path, excluded: policies[folder.beaconID]?.excluded ?? folder.result?.exclude_directories ?? [], ignoredRoots: ignoredRoots, patterns: policies[folder.beaconID]?.path_patterns)
            if overflow || rootChanged || changes.contains(where: { $0.flags & rescanFlags != 0 }) {
                reconcileIDs.insert(folder.id); changedPaths.removeValue(forKey: folder.id); queue.changed(folder.id)
            } else {
                for change in changes where (change.flags & FSEventStreamEventFlags(kFSEventStreamEventFlagItemIsDir) == 0 || change.flags & FSEventStreamEventFlags(kFSEventStreamEventFlagItemCreated | kFSEventStreamEventFlagItemRemoved | kFSEventStreamEventFlagItemRenamed) != 0) && scope.includes(change.path, directory: change.flags & FSEventStreamEventFlags(kFSEventStreamEventFlagItemIsDir) != 0) {
                    let path = URL(fileURLWithPath: change.path).standardizedFileURL.path
                    let relative = path == folder.path ? "." : String(path.dropFirst(folder.path == "/" ? 1 : folder.path.count + 1))
                    changedPaths[folder.id, default: []].insert(relative)
                    if changedPaths[folder.id, default: []].count > 512 { reconcileIDs.insert(folder.id); changedPaths.removeValue(forKey: folder.id) }
                    queue.changed(folder.id)
                }
            }
        }
        publishQueue()
    }
    private func tick() async {
        guard ready?() == true, runningID == nil else { return }
        let now = Date()
        if now >= nextRules {
            nextRules = now.addingTimeInterval(60)
            var reconnectNeeded = false
            for source in Set(folders.filter(\.enabled).map(\.beaconID)) {
                do {
                    guard let info = try await rules?(source) else { continue }
                    let old = policies[source]; policies[source] = info
                    if old?.excluded != info.excluded { reconnectNeeded = true }
                    if old?.revision != info.revision { for f in folders where f.enabled && f.beaconID == source { reconcileIDs.insert(f.id); queue.changed(f.id, immediate: true) } }
                } catch {
                    policies.removeValue(forKey: source)
                    for i in folders.indices where folders[i].beaconID == source { folders[i].issue = "Rules unavailable: " + error.localizedDescription }
                }
            }
            if reconnectNeeded { reconnect(); for f in folders where f.enabled { queue.changed(f.id) } }
        }
        if now >= nextRecovery {
            nextRecovery = now.addingTimeInterval(60)
            let recovered = folders.contains(where: { missing.contains($0.id) && (try? $0.resolved().resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true })
            if recovered || (events == nil && folders.contains(where: { $0.enabled && !missing.contains($0.id) })) { reconnect(); checkAll() }
        }

        guard ready?() == true else { publishQueue(); return }
        let eligible = Set(folders.filter { $0.enabled && !missing.contains($0.id) && policies[$0.beaconID] != nil }.map(\.id))
        guard let id = queue.next(eligible: eligible), let folder = folders.first(where: { $0.id == id }) else { publishQueue(); return }
        runningChanges = reconcileIDs.remove(id) != nil ? nil : Array(changedPaths[id] ?? []).sorted()
        changedPaths.removeValue(forKey: id)
        runningID = id; publishQueue()
        defer { runningID = nil; runningChanges = nil; publishQueue() }
        do {
            guard let result = try await inspect?(URL(fileURLWithPath: folder.path), folder.beaconID) else { return }
            guard let i = folders.firstIndex(where: { $0.id == id }), folders[i].enabled else { return }
            let old = Set(folder.result?.findings.map { $0.rule_id + "\u{1f}" + $0.path + "\u{1f}" + $0.kind } ?? [])
            let added = result.findings.filter { !old.contains($0.rule_id + "\u{1f}" + $0.path + "\u{1f}" + $0.kind) }.count
            folders[i].result = result; folders[i].issue = nil
            if result.pending == true { queue.changed(id, immediate: true) }
            save()
            if added > 0 { await notify?(folders[i], added) }
        } catch {
            if let i = folders.firstIndex(where: { $0.id == id }) { folders[i].issue = error.localizedDescription; save() }
        }
    }
}

struct WatchedProjectFoldersView: View {
    @ObservedObject var watcher: ProjectWatchController
    let add: () -> Void
    let sourceName: (UUID) -> String
    let show: (ProjectInspectionResult, UUID) -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Watched folders", systemImage: "folder.badge.gearshape").font(.title3.weight(.semibold))
                Spacer()
                Button(action: add) { Label("Add folder…", systemImage: "plus") }.wardGlassButton().wardPointer()
            }
            Text("Recheck after file changes, including while Ward is in the background.").font(.callout).foregroundStyle(.secondary)
            if !watcher.issue.isEmpty { Text(watcher.issue).foregroundStyle(.orange).font(.callout) }
            ForEach(watcher.folders) { folder in
                HStack(alignment: .top, spacing: 12) {
                    Toggle("Watch " + folder.name, isOn: Binding(get: { folder.enabled }, set: { watcher.setEnabled(folder.id, $0) })).labelsHidden().toggleStyle(.switch)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(folder.name).font(.headline)
                        Text(folder.path).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle).help(folder.path)
                        Text("Rules · " + sourceName(folder.beaconID)).font(.caption).foregroundStyle(.secondary)
                        if watcher.runningID == folder.id {
                            HStack(spacing: 6) { ProgressView().controlSize(.small); Text("Checking…") }.font(.callout)
                        } else if !folder.enabled { Text("Paused").font(.callout).foregroundStyle(.secondary) }
                        else if let issue = folder.issue { Text(issue).font(.callout).foregroundStyle(.orange) }
                        else if watcher.pendingIDs.contains(folder.id) { Text("Changes pending").font(.callout).foregroundStyle(.orange) }
                        else if let result = folder.result {
                            Text(result.title).font(.callout).foregroundStyle(result.status == "no_matches" ? .green : .orange)
                        } else { Text("Waiting for first check").font(.callout).foregroundStyle(.secondary) }
                        if let value = folder.result?.finished_at, let date = ThreatPublication.date(value) {
                            Text("Last check · " + date.formatted(date: .abbreviated, time: .shortened)).font(.caption).foregroundStyle(.secondary)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                    VStack(alignment: .trailing, spacing: 8) {
                        Button("Check now") { watcher.checkNow(folder.id) }.wardGlassButton().wardPointer().disabled(!folder.enabled || watcher.runningID == folder.id)
                        if let result = folder.result { Button("View result") { show(result, folder.beaconID) }.wardGlassButton().wardPointer() }
                    }
                    Button { watcher.remove(folder.id) } label: { Image(systemName: "trash") }.buttonStyle(.plain).wardPointer().help("Stop watching this folder")
                }.padding(14).wardGlass(radius: 14)
            }
            if watcher.folders.isEmpty { Text("Add a project or skill folder to check it automatically.").font(.callout).foregroundStyle(.secondary) }
        }.padding(20).frame(maxWidth: .infinity, alignment: .leading).wardGlass(radius: 18)
    }
}
