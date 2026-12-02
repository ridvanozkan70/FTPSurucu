import AppKit
import SwiftUI
import UniformTypeIdentifiers

@main
struct FtpSurucuApp: App {
    var body: some Scene {
        WindowGroup {
            RootView()
        }
        .defaultSize(width: 920, height: 600)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button("Yeni Bağlantı") {
                    NotificationCenter.default.post(name: .newConnection, object: nil)
                }
                .keyboardShortcut("n")
            }
        }
    }
}

extension Notification.Name {
    static let newConnection = Notification.Name("ftpsurucu.new")
}

struct Connection: Identifiable, Decodable, Equatable {
    let id: String
    let name: String
    let host: String
    let port: Int
    let username: String
    let remotePath: String
    let tls: String
    let mounted: Bool
    let mountPoint: String
    let error: String

    enum CodingKeys: String, CodingKey {
        case id, name, host, port, username, tls, mounted, error
        case remotePath = "remote_path"
        case mountPoint = "mount_point"
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        host = try container.decode(String.self, forKey: .host)
        port = try container.decode(Int.self, forKey: .port)
        username = try container.decode(String.self, forKey: .username)
        remotePath = try container.decodeIfPresent(String.self, forKey: .remotePath) ?? "/"
        tls = try container.decodeIfPresent(String.self, forKey: .tls) ?? "off"
        mounted = try container.decodeIfPresent(Bool.self, forKey: .mounted) ?? false
        mountPoint = try container.decodeIfPresent(String.self, forKey: .mountPoint) ?? ""
        error = try container.decodeIfPresent(String.self, forKey: .error) ?? ""
    }

    var address: String { "\(username)@\(host):\(port)" }
    var tlsLabel: String {
        switch tls {
        case "explicit": return "FTPS"
        case "implicit": return "FTPS, kapalı"
        default: return "düz FTP"
        }
    }
}

struct RootView: View {
    @StateObject private var store = Store()
    @State private var editorDraft: Draft?
    @State private var pendingDelete: Connection?

    var body: some View {
        VStack(spacing: 0) {
            if !store.banner.isEmpty {
                Text(store.banner)
                    .font(.callout)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .background(store.bannerBad ? Color.red.opacity(0.16) : Color.green.opacity(0.16))
            }
            split
        }
    }

    private var split: some View {
        NavigationSplitView {
            List(selection: $store.selectedID) {
                ForEach(store.connections) { item in
                    HStack(spacing: 10) {
                        Image(systemName: item.mounted ? "externaldrive.fill.badge.checkmark" : "externaldrive")
                            .foregroundStyle(item.mounted ? Color.green : Color.secondary)
                            .frame(width: 22)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.name)
                            Text(item.mounted ? "bağlı" : "kapalı")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .tag(item.id)
                    .padding(.vertical, 2)
                }
            }
            .navigationSplitViewColumnWidth(min: 220, ideal: 250)
            .navigationTitle("FTP Sürücü")
            .toolbar {
                ToolbarItem {
                    Button("Toplu") { store.openBulk() }
                        .help("Bağlantıları görüntüle, dışa aktar veya toplu ekle")
                }
                ToolbarItem {
                    Button {
                        editorDraft = Draft()
                    } label: {
                        Image(systemName: "plus")
                    }
                    .help("Yeni bağlantı")
                }
            }
        } detail: {
            if let item = store.selected {
                DetailView(item: item, busy: store.busy) { action in
                    Task { await store.perform(action, on: item) }
                } edit: {
                    Task { editorDraft = await store.draft(for: item) }
                } remove: {
                    pendingDelete = item
                }
            } else {
                EmptyState(create: { editorDraft = Draft() }, bulk: { store.openBulk() })
            }
        }
        .frame(minWidth: 760, minHeight: 480)
        .task {
            await store.refresh(report: true)
            await store.migratePasswords()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 4_000_000_000)
                if !store.busy { await store.refresh(report: false) }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .newConnection)) { _ in
            editorDraft = Draft()
        }
        .sheet(item: $editorDraft) { draft in
            EditorSheet(initial: draft) { current in
                await store.test(current)
            } save: { current, mount in
                await store.add(current, mount: mount)
            } close: {
                editorDraft = nil
            }
        }
        .sheet(isPresented: $store.bulkOpen) {
            BulkSheet { text in
                await store.importBulk(text)
            } reload: { includePasswords in
                try await store.loadBulk(includePasswords: includePasswords)
            }
        }
        .confirmationDialog(
            "\(pendingDelete?.name ?? "Bağlantı") silinsin mi?",
            isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
            titleVisibility: .visible
        ) {
            Button("Sil", role: .destructive) {
                if let item = pendingDelete {
                    pendingDelete = nil
                    Task { await store.perform(.remove, on: item) }
                }
            }
            Button("Vazgeç", role: .cancel) { pendingDelete = nil }
        } message: {
            Text("Kayıt ve anahtarlıktaki şifre silinir. Sunucudaki dosyalara dokunulmaz.")
        }
        .alert("Olmadı", isPresented: Binding(get: { store.errorMessage != nil }, set: { if !$0 { store.errorMessage = nil } })) {
            Button("Tamam", role: .cancel) {}
        } message: {
            Text(store.errorMessage ?? "")
        }
        .alert("Bağlantı", isPresented: Binding(get: { store.infoMessage != nil }, set: { if !$0 { store.infoMessage = nil } })) {
            Button("Tamam", role: .cancel) {}
        } message: {
            Text(store.infoMessage ?? "")
        }
    }
}

struct DetailView: View {
    let item: Connection
    let busy: Bool
    let action: (Store.Action) -> Void
    let edit: () -> Void
    let remove: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(item.name).font(.largeTitle.bold())
                    Text(item.address).foregroundStyle(.secondary)
                }
                Spacer()
                Text(item.mounted ? "Bağlı" : "Kapalı")
                    .font(.callout.weight(.semibold))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(item.mounted ? Color.green.opacity(0.16) : Color.secondary.opacity(0.12), in: Capsule())
                    .foregroundStyle(item.mounted ? Color.green : Color.secondary)
            }
            .padding(.bottom, 22)

            Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 10) {
                row("Uzak klasör", item.remotePath)
                row("Şifreleme", item.tlsLabel)
                row("Finder klasörü", item.mounted ? item.mountPoint : "Bağlanınca ~/FTP/\(item.name)")
            }

            if !item.error.isEmpty && !item.mounted {
                Text(item.error)
                    .font(.callout)
                    .foregroundStyle(.red)
                    .padding(.top, 16)
            }

            HStack(spacing: 10) {
                if item.mounted {
                    Button("Finder'da Aç") { action(.open) }
                        .buttonStyle(.borderedProminent)
                        .disabled(busy)
                    Button("Kopar") { action(.unmount) }
                        .disabled(busy)
                } else {
                    Button("Bağla") { action(.mount) }
                        .buttonStyle(.borderedProminent)
                        .disabled(busy)
                }
                Button("Düzenle", action: edit).disabled(busy)
                Button("Sil", role: .destructive, action: remove).disabled(busy)
                if busy { ProgressView().controlSize(.small) }
            }
            .padding(.top, 22)

            Spacer()
            Text("Dosyayı bu klasöre koyunca FTP sunucusuna yazılır. Paneli kapatmak diski ayırmaz.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        .padding(28)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .navigationTitle(item.name)
    }

    private func row(_ title: String, _ value: String) -> some View {
        GridRow {
            Text(title).foregroundStyle(.secondary)
            Text(value).textSelection(.enabled)
        }
    }
}

struct EmptyState: View {
    let create: () -> Void
    let bulk: () -> Void

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "externaldrive.badge.plus")
                .font(.system(size: 42))
                .foregroundStyle(.secondary)
            Text("Henüz FTP yok").font(.title2.bold())
            Text("Her sunucu Finder'da ayrı bir klasör olur.\nİstediğin kadar ekleyebilirsin.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
            HStack {
                Button("Yeni Bağlantı", action: create)
                    .buttonStyle(.borderedProminent)
                Button("Toplu ekle", action: bulk)
            }
            .padding(.top, 6)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct EditorSheet: View {
    let test: (Draft) async -> ActionResult
    let save: (Draft, Bool) async -> ActionResult
    let close: () -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var connectionID: String
    @State private var name: String
    @State private var host: String
    @State private var port: String
    @State private var username: String
    @State private var password: String
    @State private var remotePath: String
    @State private var tls: TlsMode
    @State private var insecure: Bool
    @State private var showPassword: Bool
    @State private var status: String
    @State private var statusBad = false
    @State private var working = false

    init(initial: Draft, test: @escaping (Draft) async -> ActionResult, save: @escaping (Draft, Bool) async -> ActionResult, close: @escaping () -> Void) {
        self.test = test
        self.save = save
        self.close = close
        let editing = !initial.connectionID.isEmpty
        _connectionID = State(initialValue: initial.connectionID)
        _name = State(initialValue: initial.name)
        _host = State(initialValue: initial.host)
        _port = State(initialValue: String(initial.port))
        _username = State(initialValue: initial.username)
        _password = State(initialValue: initial.password)
        _remotePath = State(initialValue: initial.remotePath)
        _tls = State(initialValue: TlsMode(rawValue: initial.tls) ?? .off)
        _insecure = State(initialValue: initial.insecure)
        _showPassword = State(initialValue: false)
        _status = State(initialValue: editing
            ? "Bağlantı ayarlarını değiştirip Dene ile kontrol edebilirsin."
            : "Dene, sonucu burada yazar. Kayıt, sunucu cevap vermese de durur.")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(connectionID.isEmpty ? "Yeni bağlantı" : "Bağlantıyı düzenle").font(.title2.bold())
            field("Ad", text: $name, prompt: "Kamera")
            field("Sunucu", text: $host, prompt: "192.168.1.20")
            field("Port", text: $port, prompt: "21")
            field("Kullanıcı", text: $username, prompt: "admin")
            VStack(alignment: .leading, spacing: 4) {
                Text("Şifre").font(.caption).foregroundStyle(.secondary)
                HStack {
                    if showPassword {
                        TextField("Şifre", text: $password)
                            .textFieldStyle(.roundedBorder)
                    } else {
                        SecureField("Şifre", text: $password)
                            .textFieldStyle(.roundedBorder)
                    }
                    Button(showPassword ? "Gizle" : "Göster") { showPassword.toggle() }
                }
            }
            field("Uzak klasör", text: $remotePath, prompt: "/")
            Picker("Şifreleme", selection: $tls) {
                ForEach(TlsMode.allCases) { mode in
                    Text(mode.title).tag(mode)
                }
            }
            if tls != .off {
                Toggle("Kendinden imzalı sertifikaya izin ver", isOn: $insecure)
            }
            HStack(alignment: .top, spacing: 8) {
                if working { ProgressView().controlSize(.small) }
                Text(status)
                    .font(.callout)
                    .foregroundStyle(statusBad ? Color.red : Color.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .padding(8)
            .background(statusBad ? Color.red.opacity(0.1) : Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
            HStack {
                Button("Vazgeç") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                    .disabled(working)
                Spacer()
                Button("Dene") { runTest() }
                    .disabled(working)
                Button("Kaydet") { runSave(false) }
                    .disabled(working)
                Button("Kaydet ve Bağla") { runSave(true) }
                    .buttonStyle(.borderedProminent)
                    .disabled(working)
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    private func field(_ title: String, text: Binding<String>, prompt: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            TextField(title, text: text, prompt: Text(prompt))
                .textFieldStyle(.roundedBorder)
        }
    }

    private func validatedDraft() -> Draft? {
        guard let number = Int(port.trimmingCharacters(in: .whitespacesAndNewlines)),
              (1...65_535).contains(number) else {
            status = "1 ile 65535 arasında bir port numarası gir."
            statusBad = true
            return nil
        }
        return Draft(connectionID: connectionID, name: name, host: host, port: number, username: username, password: password, remotePath: remotePath.isEmpty ? "/" : remotePath, tls: tls.rawValue, insecure: insecure)
    }

    private func runTest() {
        let missing = [host.trimmingCharacters(in: .whitespaces).isEmpty ? "sunucu" : nil,
                       username.trimmingCharacters(in: .whitespaces).isEmpty ? "kullanıcı" : nil]
            .compactMap { $0 }
        if !missing.isEmpty {
            status = "Dene için \(missing.joined(separator: " ve ")) yaz."
            statusBad = true
            return
        }
        guard let current = validatedDraft() else { return }
        working = true
        status = "\(current.username) kullanıcısı \(current.host):\(current.port) adresinde deneniyor…"
        statusBad = false
        Task {
            let result = await test(current)
            status = result.message
            statusBad = !result.ok
            working = false
        }
    }

    private func runSave(_ mount: Bool) {
        let missing = [name.trimmingCharacters(in: .whitespaces).isEmpty ? "ad" : nil,
                       host.trimmingCharacters(in: .whitespaces).isEmpty ? "sunucu" : nil,
                       username.trimmingCharacters(in: .whitespaces).isEmpty ? "kullanıcı" : nil]
            .compactMap { $0 }
        if !missing.isEmpty {
            status = "Kaydetmek için \(missing.joined(separator: ", ")) gerekli."
            statusBad = true
            return
        }
        guard let current = validatedDraft() else { return }
        working = true
        status = mount ? "Kaydediliyor, sonra bağlanılacak…" : "Kaydediliyor…"
        statusBad = false
        Task {
            let result = await save(current, mount)
            status = result.message
            statusBad = !result.ok
            working = false
            if result.close {
                close()
                dismiss()
            }
        }
    }
}

struct BulkSheet: View {
    let apply: (String) async -> ActionResult
    let reload: (Bool) async throws -> String
    @Environment(\.dismiss) private var dismiss
    @State private var hiddenText = ""
    @State private var revealedText = ""
    @State private var draft: String?
    @State private var showPasswords = false
    @State private var status = ""
    @State private var statusBad = false
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Toplu FTP").font(.title2.bold())
                Spacer()
                Button(showPasswords ? "Gizle" : "Göster") { togglePasswords() }
                    .help(showPasswords ? "Şifreleri gizle" : "Şifreleri göster ve metni düzenle")
                    .disabled(working)
            }
            Text("Her blok bir sunucu. Tek satır da olur: ad;sunucu;port;kullanici;sifre;yol")
                .font(.callout)
                .foregroundStyle(.secondary)
            Group {
                if showPasswords {
                    TextEditor(text: Binding(
                        get: { draft ?? revealedText },
                        set: { draft = $0 }
                    ))
                } else {
                    ScrollView {
                        Text(draft == nil ? hiddenText : "İçe aktarma metni gizli. Görmek ve düzenlemek için Göster’e bas.")
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .topLeading)
                            .padding(8)
                    }
                }
            }
                .font(.system(.body, design: .monospaced))
                .frame(minHeight: 280)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.secondary.opacity(0.3)))
            Text(status.isEmpty ? passwordStatus : status)
                .font(.callout)
                .foregroundStyle(statusBad ? Color.red : Color.secondary)
                .textSelection(.enabled)
            HStack {
                Button("Vazgeç") { dismiss() }
                    .disabled(working)
                Button("Dosyadan aç") { openFile() }
                    .disabled(working)
                Button("Dosyaya yaz") { saveFile() }
                    .disabled(working || (!showPasswords && draft != nil) || exportText.isEmpty)
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("İçe aktar") { importText() }
                    .buttonStyle(.borderedProminent)
                    .disabled(working || !(draft ?? revealedText).contains(where: { !$0.isWhitespace }))
            }
        }
        .padding(20)
        .frame(width: 640, height: 520)
        .task {
            working = true
            defer { working = false }
            do {
                hiddenText = try await reload(false)
            } catch {
                status = error.localizedDescription
                statusBad = true
            }
        }
    }

    private var exportText: String {
        showPasswords ? (draft ?? revealedText) : hiddenText
    }

    private var passwordStatus: String {
        showPasswords ? "Metin ve bu görünümden kaydedilen dosyalar şifreleri açık biçimde içerebilir." :
            "Şifreler gizli. Düzenlemek için Göster’e basabilirsin."
    }

    private func togglePasswords() {
        status = ""
        statusBad = false
        if showPasswords {
            showPasswords = false
            revealedText = ""
            return
        }
        if draft != nil {
            showPasswords = true
            return
        }
        working = true
        Task {
            defer { working = false }
            do {
                revealedText = try await reload(true)
                showPasswords = true
            } catch {
                status = error.localizedDescription
                statusBad = true
            }
        }
    }

    private func importText() {
        let current = draft ?? revealedText
        working = true
        status = "Kaydediliyor…"
        statusBad = false
        Task {
            let result = await apply(current)
            status = result.message
            statusBad = !result.ok
            working = false
            if result.close { dismiss() }
        }
    }

    private func openFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.plainText]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            do {
                draft = try String(contentsOf: url, encoding: .utf8)
                status = statusForOpenedFile
                statusBad = false
            } catch {
                status = error.localizedDescription
                statusBad = true
            }
        }
    }

    private var statusForOpenedFile: String {
        showPasswords ? "Dosya açıldı. Metin şifreleri açık biçimde içerebilir." : "Dosya açıldı. İçe aktar ile kaydedebilirsin."
    }

    private func saveFile() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.plainText]
        panel.nameFieldStringValue = "ftp-baglantilar.txt"
        if panel.runModal() == .OK, let url = panel.url {
            do {
                try exportText.write(to: url, atomically: true, encoding: .utf8)
                status = "Yazıldı: \(url.path)"
                statusBad = false
            } catch {
                status = error.localizedDescription
                statusBad = true
            }
        }
    }
}

struct PasswordSheet: View {
    let name: String
    let save: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("\(name) şifresi").font(.title2.bold())
            SecureField("Yeni şifre", text: $password)
            HStack {
                Button("Vazgeç") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Spacer()
                Button("Kaydet") { save(password) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 380)
    }
}

enum TlsMode: String, CaseIterable, Identifiable {
    case off, explicit, implicit
    var id: String { rawValue }
    var title: String {
        switch self {
        case .off: return "Yok, düz FTP"
        case .explicit: return "FTPS"
        case .implicit: return "FTPS, port 990"
        }
    }
}

struct Draft: Identifiable {
    var connectionID = ""
    var name = ""
    var host = ""
    var port = 21
    var username = ""
    var password = ""
    var remotePath = "/"
    var tls = "off"
    var insecure = false
    var id: String { connectionID.isEmpty ? "yeni" : connectionID }

    var payload: [String: Any] {
        var body: [String: Any] = [
            "name": name,
            "host": host,
            "port": port,
            "username": username,
            "password": password,
            "remote_path": remotePath,
            "tls": tls,
            "tls_insecure": insecure,
        ]
        if !connectionID.isEmpty {
            body["id"] = connectionID
        }
        return body
    }
}

@MainActor
final class Store: ObservableObject {
    enum Action { case mount, unmount, open, remove }

    @Published var connections: [Connection] = []
    @Published var selectedID: String?
    @Published var busy = false
    @Published var errorMessage: String?
    @Published var infoMessage: String?
    @Published var banner = ""
    @Published var bannerBad = false
    @Published var bulkOpen = false

    var selected: Connection? {
        connections.first { $0.id == selectedID }
    }

    func refresh(report: Bool) async {
        do {
            let data = try await Bridge.call("liste")
            let decoded = try JSONDecoder().decode(ListResponse.self, from: data)
            connections = decoded.connections
            if selectedID == nil || !connections.contains(where: { $0.id == selectedID }) {
                selectedID = connections.first?.id
            }
        } catch {
            if report { errorMessage = error.localizedDescription }
        }
    }

    func add(_ draft: Draft, mount: Bool) async -> ActionResult {
        var body = draft.payload
        body["mount"] = mount
        let result = await work("ekle", body: body, refreshAfter: true)
        if result.saved {
            show(result.message, bad: !result.ok)
        }
        return ActionResult(ok: result.ok, message: result.message, close: result.ok && result.saved, saved: result.saved)
    }

    func test(_ draft: Draft) async -> ActionResult {
        await work("dene", body: draft.payload, refreshAfter: false)
    }

    func migratePasswords() async {
        guard !connections.isEmpty else { return }
        do {
            let data = try await Bridge.call("anahtarlik-guncelle")
            let response = try JSONDecoder().decode(KeychainMigrationResponse.self, from: data)
            if !response.failed.isEmpty {
                show("Anahtar Zinciri geçişi tamamlanamadı: \(response.failed.joined(separator: ", ")).", bad: true)
            }
        } catch {
            show(error.localizedDescription, bad: true)
        }
    }

    func draft(for item: Connection) async -> Draft? {
        do {
            let data = try await Bridge.call("oku", body: ["id": item.id])
            let decoded = try JSONDecoder().decode(EditPayload.self, from: data)
            return decoded.connection.asDraft
        } catch {
            show(error.localizedDescription, bad: true)
            return nil
        }
    }

    func openBulk() {
        bulkOpen = true
    }

    func loadBulk(includePasswords: Bool) async throws -> String {
        let data = try await Bridge.call("disa", body: ["include_passwords": includePasswords])
        return try JSONDecoder().decode(TextResponse.self, from: data).text
    }

    func importBulk(_ text: String) async -> ActionResult {
        let result = await work("ice", body: ["text": text], refreshAfter: true)
        if result.ok {
            show(result.message, bad: false)
            return ActionResult(ok: true, message: result.message, close: true, saved: true)
        }
        return result
    }

    func changePassword(_ item: Connection, password: String) async -> Bool {
        let result = await work("sifre", body: ["id": item.id, "password": password], refreshAfter: false)
        show(result.message, bad: !result.ok)
        return result.ok
    }

    func perform(_ action: Action, on item: Connection) async {
        let name: String
        switch action {
        case .mount: name = "bagla"
        case .unmount: name = "kopar"
        case .open: name = "ac"
        case .remove: name = "sil"
        }
        let result = await work(name, body: ["id": item.id], refreshAfter: true)
        show(result.message, bad: !result.ok)
    }

    private func show(_ message: String, bad: Bool) {
        banner = message
        bannerBad = bad
        if bad {
            errorMessage = message
        }
    }

    private func work(_ action: String, body: [String: Any], refreshAfter: Bool) async -> ActionResult {
        do {
            busy = true
            defer { busy = false }
            let data = try await Bridge.call(action, body: body)
            let decoded = try JSONDecoder().decode(ResultResponse.self, from: data)
            if refreshAfter { await refresh(report: false) }
            let message = decoded.message ?? (decoded.ok ? "Tamam" : "Olmadı")
            let saved = decoded.saved ?? decoded.ok
            return ActionResult(ok: decoded.ok, message: message, close: decoded.ok, saved: saved)
        } catch {
            return ActionResult(ok: false, message: error.localizedDescription, close: false, saved: false)
        }
    }
}

struct ActionResult {
    var ok: Bool
    var message: String
    var close: Bool = false
    var saved: Bool = false
}

struct ResultResponse: Decodable {
    let ok: Bool
    let message: String?
    let saved: Bool?
    let text: String?

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ok = try container.decodeIfPresent(Bool.self, forKey: .ok) ?? true
        message = try container.decodeIfPresent(String.self, forKey: .message)
        saved = try container.decodeIfPresent(Bool.self, forKey: .saved)
        text = try container.decodeIfPresent(String.self, forKey: .text)
    }

    enum CodingKeys: String, CodingKey {
        case ok, message, saved, text
    }
}

struct ListResponse: Decodable {
    let connections: [Connection]
}

struct KeychainMigrationResponse: Decodable {
    let failed: [String]
}

struct MessageResponse: Decodable {
    let message: String
}

struct TextResponse: Decodable {
    let text: String
}

struct EditPayload: Decodable {
    let connection: EditableConnection
}

struct EditableConnection: Decodable {
    let id: String
    let name: String
    let host: String
    let port: Int
    let username: String
    let password: String
    let remotePath: String
    let tls: String
    let tlsInsecure: Bool

    enum CodingKeys: String, CodingKey {
        case id, name, host, port, username, password, tls
        case remotePath = "remote_path"
        case tlsInsecure = "tls_insecure"
    }

    var asDraft: Draft {
        Draft(connectionID: id, name: name, host: host, port: port, username: username, password: password, remotePath: remotePath, tls: tls, insecure: tlsInsecure)
    }
}

enum Bridge {
    static func call(_ action: String, body: [String: Any] = [:]) async throws -> Data {
        let root = Bundle.main.resourceURL ?? Bundle.main.bundleURL
        let payload = try JSONSerialization.data(withJSONObject: body)
        return try await Task.detached {
            try run(action, root: root, payload: payload)
        }.value
    }

    private static func run(_ action: String, root: URL, payload: Data) throws -> Data {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-m", "ftpsurucu", "json", action]
        var environment = ProcessInfo.processInfo.environment
        environment["PYTHONPATH"] = root.path
        environment["PYTHONIOENCODING"] = "utf-8"
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        process.environment = environment
        process.currentDirectoryURL = root
        let input = Pipe()
        let output = Pipe()
        let errors = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = errors
        try process.run()
        input.fileHandleForWriting.write(payload)
        try? input.fileHandleForWriting.close()
        let box = PipeBox()
        let collected = DispatchGroup()
        collected.enter()
        DispatchQueue.global().async {
            box.data = output.fileHandleForReading.readDataToEndOfFile()
            collected.leave()
        }
        collected.enter()
        DispatchQueue.global().async {
            box.error = errors.fileHandleForReading.readDataToEndOfFile()
            collected.leave()
        }
        process.waitUntilExit()
        collected.wait()
        if process.terminationStatus != 0 {
            if let object = try? JSONSerialization.jsonObject(with: box.data) as? [String: Any],
               let message = object["error"] as? String, !message.isEmpty {
                throw BridgeError(message)
            }
            let detail = String(data: box.error, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            throw BridgeError(detail.isEmpty ? "İşlem başarısız" : detail)
        }
        return box.data
    }
}

private final class PipeBox: @unchecked Sendable {
    var data = Data()
    var error = Data()
}

struct BridgeError: LocalizedError, Sendable {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
