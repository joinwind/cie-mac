import SwiftUI
import CryptoTokenKit

@main
struct CIEMacApp: App {
    @NSApplicationDelegateAdaptor(Delegate.self) var delegate
    var body: some Scene {
        Window("CIE Mac", id: "main") { MainView() }
            .windowResizability(.contentSize)
            .commands { CommandGroup(replacing: .newItem) {} }
    }
}
final class Delegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ s: NSApplication) -> Bool { true }
}

enum CardState: Equatable {
    case noReader, noCard(String), otherCard(String), reading(String), unpaired(String)
    case paired(name: String, expiry: String, expired: Bool), failed(String)
}

@MainActor final class Model: ObservableObject {
    @Published var state: CardState = .noReader
    @Published var paired: [CIEPaired] = []
    @Published var busy: String?
    @Published var message: (text: String, isError: Bool)?
    // Do Safari and Chrome see the card? macOS reads it only when it is placed on the reader.
    enum Browsers { case checking, ready, needsReinsert }
    @Published var browsers = Browsers.checking
    private let watcher = TKTokenWatcher()
    private var missing = 0
    private var asking = false
    private var asked = Date.distantPast
    private var seen = ""
    private var timer: Timer?
    private var polling = false

    func start() {
        paired = CIEService.pairedCards()
        poll()
        timer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { [weak self] _ in Task { @MainActor in self?.poll() } }
    }
    // Asks macOS for the certificate itself, as browsers do: a card can stay listed without one
    // (for instance when the app is updated while the card is on the reader).
    private func checkBrowsers() {
        guard case .paired = state else { missing = 0; browsers = .checking; return }
        let ids = watcher.tokenIDs.filter { $0.hasPrefix("local.cie-mac.token:") }
        if ids.isEmpty { report(visible: false); return }
        guard !asking, browsers != .ready || Date().timeIntervalSince(asked) > 10 else { return }
        asking = true
        Task {
            // Slow when the certificate is missing: never on the main thread
            let found = await Task.detached {
                ids.contains { id in
                    var r: CFTypeRef?
                    return SecItemCopyMatching([kSecClass: kSecClassIdentity, kSecAttrTokenID: id, kSecReturnRef: true,
                                                kSecMatchLimit: kSecMatchLimitOne] as CFDictionary, &r) == errSecSuccess
                }
            }.value
            asking = false; asked = Date()
            guard case .paired = state else { return }
            if !found { missing = max(missing, 3) }
            report(visible: found && !watcher.tokenIDs.filter(ids.contains).isEmpty)
        }
    }
    private func report(visible: Bool) {
        if visible { missing = 0; browsers = .ready; return }
        missing += 1
        browsers = missing > 3 ? .needsReinsert : .checking   // reading takes a couple of seconds
    }
    func recheck() { seen = ""; poll() }

    // Watches the readers; talks to a CIE once, when it appears.
    private func poll() {
        guard busy == nil, !polling else { return }
        checkBrowsers()
        polling = true
        Task {
            defer { polling = false }
            let readers = await Task.detached { (try? CIEService.readers()) ?? [] }.value
            guard busy == nil else { return }
            guard let cie = readers.first(where: \.isCie) else {
                seen = ""
                let empty = readers.first { !$0.cardPresent }
                state = readers.isEmpty ? .noReader : empty != nil ? .noCard(empty!.name) : .otherCard(readers[0].name)
                return
            }
            guard seen != cie.name else { return }
            seen = cie.name
            state = .reading(cie.name)
            let r = await Task.detached { Result { try CIEService.currentCard() } }.value
            switch r {
            case .success(let c):
                if let n = c.name { state = .paired(name: n, expiry: c.expiry ?? "", expired: c.expired) } else { state = .unpaired(cie.chip) }
            case .failure(let e): state = .failed(e.localizedDescription)
            }
        }
    }

    func run(_ title: String, success: String, _ work: @escaping @Sendable () throws -> Void) async -> Bool {
        guard busy == nil else { return false }
        busy = title; message = nil
        let r = await Task.detached { Result { try work() } }.value
        busy = nil
        paired = CIEService.pairedCards()
        recheck()
        switch r {
        case .success: message = (success, false); return true
        case .failure(let e): message = (e.localizedDescription, true); return false
        }
    }
    nonisolated func progress(_ s: String) { Task { @MainActor in if self.busy != nil { self.busy = s } } }
    func forget(_ c: CIEPaired) {
        do { try CIEService.forget(c.cardID); message = ("Abbinamento rimosso.", false) } catch { message = (error.localizedDescription, true) }
        paired = CIEService.pairedCards()
        recheck()
    }
}

enum Page: String, CaseIterable, Identifiable {
    case card = "Carta", pin = "Cambia PIN", puk = "Sblocca PIN", firefox = "Firefox"
    var id: String { rawValue }
}

struct MainView: View {
    @StateObject private var m = Model()
    @State private var page = Page.card
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            StatusView(state: m.state, retry: m.recheck)
            if case .paired = m.state { BrowserStatus(status: m.browsers) }
            Picker("", selection: $page) { ForEach(Page.allCases) { Text($0.rawValue).tag($0) } }
                .pickerStyle(.segmented).labelsHidden()
            Group {
                switch page {
                case .card: CardPage(m: m)
                case .pin: ChangePinPage(m: m)
                case .puk: UnblockPage(m: m)
                case .firefox: FirefoxPage()
                }
            }
            .frame(maxWidth: .infinity, minHeight: 230, alignment: .topLeading)
            .disabled(m.busy != nil)
            Divider()
            HStack(spacing: 8) {
                if let b = m.busy {
                    ProgressView().controlSize(.small)
                    Text(b + " Non spostare la carta.")
                } else if let msg = m.message {
                    Image(systemName: msg.isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .foregroundStyle(msg.isError ? .red : .green)
                    Text(msg.text).textSelection(.enabled)
                } else {
                    Text("App non ufficiale, basata sul codice pubblico del middleware CIE.").foregroundStyle(.secondary)
                }
            }
            .font(.callout).frame(minHeight: 34, alignment: .topLeading).fixedSize(horizontal: false, vertical: true)
        }
        .padding(22).frame(width: 520)
        .onAppear { m.start() }
        .onChange(of: page) { m.message = nil }
    }
}

struct BrowserStatus: View {
    let status: Model.Browsers
    var body: some View {
        switch status {
        case .ready:
            Label("Safari e Chrome vedono la carta.", systemImage: "checkmark.circle.fill").foregroundStyle(.green)
        case .checking:
            Label("Controllo se i browser vedono la carta…", systemImage: "hourglass").foregroundStyle(.secondary)
        case .needsReinsert:
            VStack(alignment: .leading, spacing: 3) {
                Label("Solleva la carta e riappoggiala", systemImage: "arrow.up.arrow.down.circle.fill").font(.headline)
                Text("Safari e Chrome non la vedono ancora: macOS la legge solo quando la appoggi. Non serve rifare l'abbinamento.")
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(10).frame(maxWidth: .infinity, alignment: .leading)
            .background(.orange.opacity(0.2), in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

struct StatusView: View {
    let state: CardState
    let retry: () -> Void
    var body: some View {
        let (icon, color, title, sub) = content
        HStack(spacing: 14) {
            Image(systemName: icon).font(.system(size: 30)).foregroundStyle(color).frame(width: 42)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.title3.weight(.semibold))
                Text(sub).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if case .failed = state { Button("Riprova", action: retry) }
        }
        .accessibilityElement(children: .combine)
    }
    private var content: (String, Color, String, String) {
        switch state {
        case .noReader: ("cable.connector.slash", .secondary, "Nessun lettore", "Collega il lettore di smart card al Mac.")
        case .noCard(let r): ("creditcard", .secondary, "Lettore pronto", "Appoggia la CIE sul lettore \(r).")
        case .otherCard(let r): ("creditcard.trianglebadge.exclamationmark", .orange, "Nessuna CIE trovata", "\(r) contiene una carta di altro tipo.")
        case .reading(let r): ("creditcard.and.123", .accentColor, "Lettura della carta…", r)
        case .unpaired(let c): ("creditcard.fill", .orange, "CIE da abbinare", "Chip \(c). Abbinala per usarla con i browser.")
        case .paired(let n, let e, let x): ("checkmark.seal.fill", x ? .orange : .green, n, x ? "Certificato scaduto il \(e)." : "Carta abbinata. Certificato valido fino al \(e).")
        case .failed(let t): ("exclamationmark.triangle.fill", .red, "Lettura non riuscita", t + ". Riposiziona la carta e riprova.")
        }
    }
}

struct CodeField: View {
    let title: String
    @Binding var text: String
    var length = 8
    var body: some View {
        LabeledContent(title) {
            SecureField("", text: $text, prompt: Text("\(length) cifre")).labelsHidden().frame(width: 130)
                .textContentType(nil)
                .onChange(of: text) { _, v in
                    let c = String(v.filter { ("0"..."9").contains($0) }.prefix(length))
                    if c != v { text = c }
                }
                .accessibilityLabel(title)
        }
    }
}

struct CardPage: View {
    @ObservedObject var m: Model
    @State private var pin = ""
    @State private var testPin = ""
    @State private var toForget: CIEPaired?
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if case .paired = m.state {
                Text("Prova la carta con una firma di test: serve a controllare PIN, chip e certificato.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    CodeField(title: "Ultime 4 cifre del PIN", text: $testPin, length: 4)
                    Button("Prova") {
                        let p = testPin; testPin = ""
                        Task { _ = await m.run("Firma di prova…", success: "Funziona: PIN corretto e firma verificata.") { try CIEService.testPin(p) } }
                    }.disabled(testPin.count != 4)
                }
            } else if !ready && !m.paired.isEmpty {
                Text("La tua carta è già abbinata: non serve rifarlo. Appoggiala sul lettore e usala nei browser.")
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("Per abbinare la carta scrivi il PIN completo di 8 cifre. Poi nei browser basteranno le ultime 4.")
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    CodeField(title: "PIN", text: $pin)
                    Button("Abbina") {
                        let p = pin, model = m; pin = ""
                        Task {
                            _ = await m.run("Abbinamento…", success: "Carta abbinata. Ora sollevala e riappoggiala, così Safari e Chrome la vedono.") {
                                try CIEService.pair(withPin: p) { model.progress($0) }
                            }
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(pin.count != 8 || !ready)
                }
                Text("Dopo 3 PIN sbagliati la carta si blocca e serve il PUK.").font(.callout).foregroundStyle(.secondary)
            }
            if !m.paired.isEmpty {
                Text("Carte abbinate").font(.headline).padding(.top, 6)
                ForEach(m.paired, id: \.cardID) { c in
                    HStack { Text(c.name); Spacer(); Button("Rimuovi…") { toForget = c } }
                }
            }
        }
        .confirmationDialog("Rimuovere l'abbinamento?", isPresented: Binding(get: { toForget != nil }, set: { if !$0 { toForget = nil } }), presenting: toForget) { c in
            Button("Rimuovi", role: .destructive) { m.forget(c) }
            Button("Annulla", role: .cancel) {}
        } message: { c in Text("I browser non useranno più la CIE di \(c.name) finché non la abbini di nuovo. Non serve a risolvere problemi con i browser: in quel caso basta sollevare la carta e riappoggiarla.") }
    }
    private var ready: Bool { if case .unpaired = m.state { true } else { false } }
}

struct NewPinFields: View {
    @Binding var new: String
    @Binding var again: String
    var body: some View {
        CodeField(title: "Nuovo PIN", text: $new)
        CodeField(title: "Ripeti il nuovo PIN", text: $again)
        if let p = Self.problem(new, again) { Text(p).font(.callout).foregroundStyle(.red) }
    }
    static func problem(_ a: String, _ b: String) -> String? {
        guard a.count == 8 else { return nil }
        if let w = CIEService.weakness(ofPin: a) { return w }
        return b.count == 8 && a != b ? "I due PIN non coincidono" : nil
    }
    static func ok(_ a: String, _ b: String) -> Bool { a.count == 8 && a == b && problem(a, b) == nil }
}

struct ChangePinPage: View {
    @ObservedObject var m: Model
    @State private var old = ""
    @State private var new = ""
    @State private var again = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            CodeField(title: "PIN attuale", text: $old)
            NewPinFields(new: $new, again: $again)
            Button("Cambia PIN") {
                let o = old, n = new; old = ""; new = ""; again = ""
                Task { _ = await m.run("Cambio del PIN…", success: "PIN cambiato.") { try CIEService.changePin(o, to: n) } }
            }.disabled(old.count != 8 || !NewPinFields.ok(new, again) || !m.state.hasCie)
            Text("Il PIN vale ovunque usi la CIE, non solo su questo Mac.").font(.callout).foregroundStyle(.secondary)
        }
    }
}

struct UnblockPage: View {
    @ObservedObject var m: Model
    @State private var puk = ""
    @State private var new = ""
    @State private var again = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Usa il PUK se il PIN è bloccato. Il PUK è di 8 cifre, la prima metà sulla ricevuta della richiesta, la seconda nella lettera arrivata con la carta.")
                .fixedSize(horizontal: false, vertical: true)
            CodeField(title: "PUK", text: $puk)
            NewPinFields(new: $new, again: $again)
            Button("Sblocca") {
                let p = puk, n = new; puk = ""; new = ""; again = ""
                Task { _ = await m.run("Sblocco del PIN…", success: "PIN sbloccato e sostituito.") { try CIEService.unblock(withPuk: p, newPin: n) } }
            }.disabled(puk.count != 8 || !NewPinFields.ok(new, again) || !m.state.hasCie)
            Text("Anche il PUK ha un numero limitato di tentativi. Se si blocca, la carta va sostituita.").font(.callout).foregroundStyle(.secondary)
        }
    }
}

extension CardState { var hasCie: Bool { switch self { case .unpaired, .paired: true; default: false } } }

struct FirefoxPage: View {
    @State private var copied = false
    private var path: String { Bundle.main.privateFrameworksPath! + "/libcie-pkcs11.dylib" }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Safari e Chrome non richiedono altro. Firefox va configurato una volta:").fixedSize(horizontal: false, vertical: true)
            Text("1. Apri Impostazioni, Privacy e sicurezza, Dispositivi di sicurezza.")
            Text("2. Premi Carica e scrivi CIE come nome del modulo.")
            Text("3. Come nome del file incolla questo percorso:")
            Text(path).font(.system(.callout, design: .monospaced)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            Button(copied ? "Copiato" : "Copia percorso") {
                NSPasteboard.general.clearContents(); NSPasteboard.general.setString(path, forType: .string); copied = true
            }
            Text("Quando Firefox chiede la password del dispositivo, scrivi le ultime 4 cifre del PIN.").font(.callout).foregroundStyle(.secondary)
        }
    }
}
