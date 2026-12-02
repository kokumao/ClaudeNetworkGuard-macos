import AppKit
import Foundation
import NetworkExtension
import SystemExtensions
import Darwin

final class AppDelegate: NSObject, NSApplicationDelegate, OSSystemExtensionRequestDelegate {
    private var window: NSWindow!
    private let interfaces = NSPopUpButton(frame: .zero, pullsDown: false)
    private let ip = NSTextField(string: "")
    private let optIn = NSButton(checkboxWithTitle: "Разрешаю испытания версии, ещё не проверенной на настоящем Mac", target: nil, action: nil)
    private let status = NSTextField(wrappingLabelWithString: "Проверяю системную защиту…")
    private let details = NSTextView()
    private var manager: NEAppProxyProviderManager?
    private var catalog = CatalogResult()
    private var catalogReady = false
    private var scanning = false
    private var pendingConfig: GuardConfiguration?
    private var polling: Timer?
    private var hostID: String { Bundle.main.bundleIdentifier ?? "invalid" }
    private var extensionID: String { hostID + ".Proxy" }

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildWindow(); refreshInterfaces()
        ip.stringValue = UserDefaults.standard.string(forKey: "expectedPublicIP") ?? ""
        scan()
        polling = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in self?.loadAndReport() }
    }
    private func button(_ title: String, _ action: Selector) -> NSButton { NSButton(title: title, target: self, action: action) }
    private func buildWindow() {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 720, height: 610),
            styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "ClaudeNetworkGuard — испытания"; window.isReleasedWhenClosed = false
        let stack = NSStackView(); stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false; window.contentView!.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor, constant: 22),
            stack.trailingAnchor.constraint(equalTo: window.contentView!.trailingAnchor, constant: -22),
            stack.topAnchor.constraint(equalTo: window.contentView!.topAnchor, constant: 22),
            stack.bottomAnchor.constraint(equalTo: window.contentView!.bottomAnchor, constant: -22)])
        let warning = NSTextField(wrappingLabelWithString:
            "Для испытаний. Системные правила сохраняются независимо от окна программы. Для выбранных приложений и их помощников доступ разрешается только через проверенный VPN. Реальные проверки утечек ещё предстоят.")
        warning.textColor = .systemOrange; stack.addArrangedSubview(warning)
        stack.addArrangedSubview(NSTextField(labelWithString: "VPN-интерфейс:"))
        let row = NSStackView(views: [interfaces, button("Обновить", #selector(refreshInterfaces))]); row.spacing = 10
        stack.addArrangedSubview(row)
        stack.addArrangedSubview(NSTextField(labelWithString: "Доверенный внешний IPv4 твоего VPN:"))
        ip.placeholderString = "Внешний IP при включённом VPN"; stack.addArrangedSubview(ip)
        ip.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        let apps = NSStackView(views: [button("Проверить программы", #selector(scan)), button("Добавить путь", #selector(addPaths))]); apps.spacing = 10
        stack.addArrangedSubview(apps); stack.addArrangedSubview(optIn)
        stack.addArrangedSubview(button("1. Подготовить системные правила", #selector(activate)))
        stack.addArrangedSubview(button("2. Проверить и включить", #selector(start)))
        stack.addArrangedSubview(button("Настройки удаления защиты", #selector(removalSettings)))
        status.font = .boldSystemFont(ofSize: 13); stack.addArrangedSubview(status)
        let scroll = NSScrollView(); scroll.hasVerticalScroller = true; scroll.documentView = details
        details.isEditable = false; details.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        details.autoresizingMask = [.width]; details.isVerticallyResizable = true
        stack.addArrangedSubview(scroll)
        scroll.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 170).isActive = true
        window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        let menu = NSMenu(), appItem = NSMenuItem(), submenu = NSMenu()
        submenu.addItem(withTitle: "Завершить окно управления", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = submenu; menu.addItem(appItem); NSApp.mainMenu = menu
    }
    @objc private func refreshInterfaces() {
        let wanted = interfaces.titleOfSelectedItem ?? UserDefaults.standard.string(forKey: "interfaceName")
        var list: UnsafeMutablePointer<ifaddrs>?, names = Set<String>()
        if getifaddrs(&list) == 0 {
            var item = list
            while let entry = item {
                let name = String(cString: entry.pointee.ifa_name)
                if name.range(of: "^utun[0-9]+$", options: .regularExpression) != nil { names.insert(name) }
                item = entry.pointee.ifa_next
            }
            freeifaddrs(list)
        }
        interfaces.removeAllItems(); interfaces.addItems(withTitles: names.sorted())
        if let wanted, names.contains(wanted) { interfaces.selectItem(withTitle: wanted) }
    }
    @objc private func addPaths() {
        let panel = NSOpenPanel(); panel.canChooseFiles = true; panel.canChooseDirectories = true; panel.allowsMultipleSelection = true
        panel.message = "Выбери дополнительные приложения или папки с Claude, Node, Bun и Python."
        guard panel.runModal() == .OK else { return }
        let existing = UserDefaults.standard.stringArray(forKey: "extraPaths") ?? []
        UserDefaults.standard.set(Array(Set(existing + panel.urls.map(\.path))).sorted(), forKey: "extraPaths")
        scan()
    }
    @objc private func scan() {
        guard !scanning else { return }; scanning = true; catalogReady = false
        status.stringValue = "Проверяю подписи установленных программ…"
        let hostID = self.hostID, extra = UserDefaults.standard.stringArray(forKey: "extraPaths") ?? []
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let result = AppCatalog.scan(policy: try PolicyEngine(), hostBundleID: hostID, extraPaths: extra)
                DispatchQueue.main.async {
                    self.scanning = false; self.catalog = result; self.catalogReady = true
                    self.details.string = result.targets.map { "\($0.signingIdentifier) — \($0.sourcePath)" }.joined(separator: "\n")
                    if !result.unresolved.isEmpty { self.details.string += "\nНе удалось подтвердить подписи:\n" + result.unresolved.joined(separator: "\n") }
                    self.loadAndReport()
                }
            } catch { DispatchQueue.main.async { self.scanning = false; self.show(error) } }
        }
    }
    private func desiredConfiguration() throws -> GuardConfiguration {
        let config = GuardConfiguration(interfaceName: interfaces.titleOfSelectedItem ?? "",
            expectedPublicIP: ip.stringValue.trimmingCharacters(in: .whitespacesAndNewlines))
        guard try PolicyEngine().call("validateConfiguration", [config.dictionary])["valid"] as? Bool == true else {
            throw GuardError.message("Выбери utun-интерфейс и укажи действительный внешний IPv4 VPN.")
        }
        return config
    }
    private func requireCatalog() throws {
        guard catalogReady, !catalog.truncated, !catalog.targets.isEmpty, catalog.unresolved.isEmpty else {
            throw GuardError.message("Сначала проверь программы. Нужен непустой список с подтверждёнными подписями; неподписанные программы нельзя молча пропускать.")
        }
    }
    @objc private func activate() {
        do {
            guard optIn.state == .on else { throw GuardError.message("Подтверди запуск для испытаний.") }
            try requireCatalog()
            guard Bundle.main.bundleURL.path.hasPrefix("/Applications/") else { throw GuardError.message("Перенеси подписанное приложение в /Applications.") }
            pendingConfig = try desiredConfiguration()
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
            request.delegate = self; OSSystemExtensionManager.shared.submitRequest(request)
            status.stringValue = "Разреши системное расширение в macOS."
        } catch { show(error) }
    }
    private func createProfile() {
        do {
            guard let config = pendingConfig else { return }; pendingConfig = nil
            let provider = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions/\(extensionID).systemextension")
            let signature = try CodeIdentity.read(provider)
            guard signature.identifier == extensionID else { throw GuardError.message("Подпись расширения не соответствует приложению.") }
            let uuid = UUID(uuidString: UserDefaults.standard.string(forKey: "vpnUUID") ?? "") ?? UUID()
            let data = try PerAppProfile.build(configuration: config, targets: catalog.targets, toolHosts: catalog.toolHosts,
                hostBundleID: hostID, providerRequirement: signature.requirement, vpnUUID: uuid)
            let directory = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first!
            let file = directory.appendingPathComponent("ClaudeNetworkGuard.mobileconfig")
            try data.write(to: file, options: .atomic)
            UserDefaults.standard.set(uuid.uuidString, forKey: "vpnUUID")
            UserDefaults.standard.set(config.interfaceName, forKey: "interfaceName")
            UserDefaults.standard.set(config.expectedPublicIP, forKey: "expectedPublicIP")
            status.stringValue = "Установи сохранённые системные правила в настройках macOS, затем нажми «Проверить и включить»."
            NSWorkspace.shared.open(file)
        } catch { show(error) }
    }
    private func verify(_ manager: NEAppProxyProviderManager) throws {
        try requireCatalog()
        guard manager.routingMethod == .sourceApplication, manager.isEnabled, manager.isOnDemandEnabled,
              let proto = manager.protocolConfiguration as? NETunnelProviderProtocol,
              proto.providerBundleIdentifier == extensionID, proto.disconnectOnSleep == false,
              let json = proto.providerConfiguration?["configuration"] as? String else {
            throw GuardError.message("Нет действующих постоянных системных правил. Установи профиль защиты.")
        }
        let installed = try JSONDecoder().decode(GuardConfiguration.self, from: Data(json.utf8))
        guard NSDictionary(dictionary: installed.dictionary).isEqual(to: try desiredConfiguration().dictionary) else {
            throw GuardError.message("Параметры изменились: подготовь и установи обновлённые системные правила.")
        }
        guard let demand = manager.onDemandRules, !demand.isEmpty, demand.allSatisfy({ $0.action == .connect }) else {
            throw GuardError.message("Системные правила допускают обход VPN. Запуск запрещён.")
        }
        let rules = manager.appRules ?? []
        for target in catalog.targets {
            let requirement = try PerAppProfile.identifierRequirement(target.signingIdentifier)
            guard rules.contains(where: {
                $0.matchSigningIdentifier == target.signingIdentifier && $0.matchDesignatedRequirement == requirement &&
                $0.matchTools == nil && $0.matchDomains == nil && $0.matchPath == nil
            }) else { throw GuardError.message("Нет полного системного правила для \(target.signingIdentifier). Обнови профиль защиты.") }
        }
        let targetIDs = Set(catalog.targets.map(\.signingIdentifier))
        for host in catalog.toolHosts {
            guard rules.contains(where: { rule in
                rule.matchSigningIdentifier == host.signingIdentifier && rule.matchDomains == nil && rule.matchPath == nil &&
                rule.matchDesignatedRequirement == (try? PerAppProfile.identifierRequirement(host.signingIdentifier)) &&
                Set((rule.matchTools ?? []).filter { $0.matchDomains == nil && $0.matchPath == nil && $0.matchTools == nil &&
                    $0.matchDesignatedRequirement == (try? PerAppProfile.identifierRequirement($0.matchSigningIdentifier)) }.map(\.matchSigningIdentifier)).isSuperset(of: targetIDs)
            }) else { throw GuardError.message("Не защищены помощники \(host.signingIdentifier). Обнови системные правила.") }
        }
    }
    private func loadAndReport(start: Bool = false) {
        guard catalogReady, !scanning else { return }
        NEAppProxyProviderManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                if let error { self.status.stringValue = error.localizedDescription; return }
                self.manager = managers?.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == self.extensionID })
                guard let manager = self.manager else { self.status.stringValue = "Системные правила ещё не установлены. Защита не подтверждена."; return }
                do {
                    try self.verify(manager)
                    if start && manager.connection.status == .disconnected { try manager.connection.startVPNTunnel() }
                    self.report(manager)
                } catch { self.status.stringValue = error.localizedDescription }
            }
        }
    }
    @objc private func start() { loadAndReport(start: true) }
    private func report(_ manager: NEAppProxyProviderManager) {
        guard manager.connection.status == .connected, let session = manager.connection as? NETunnelProviderSession else {
            status.stringValue = "Системные правила установлены. Расширение не подключено; выбранным программам сеть запрещена."; return
        }
        do {
            try session.sendProviderMessage(Data("status".utf8)) { response in
                DispatchQueue.main.async {
                    guard let response, let object = (try? JSONSerialization.jsonObject(with: response)) as? [String: Any],
                          object["routingMode"] as? String == "per-app" else {
                        self.status.stringValue = "Нет подтверждённого ответа расширения."; return
                    }
                    self.status.stringValue = object["state"] as? String == "VPN_ONLY_DEVELOPMENT" ?
                        "Системные правила проверены; соединения через VPN. Режим испытаний." :
                        "Системные правила проверены; соединения выбранных программ заблокированы."
                    self.details.string = String(data: (try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])) ?? Data(), encoding: .utf8) ?? ""
                }
            }
        } catch { status.stringValue = "Нет связи с расширением. Действуют системные правила блокировки." }
    }
    @objc private func removalSettings() {
        let alert = NSAlert(); alert.messageText = "Удаление системной защиты"
        alert.informativeText = "Удаление профиля ClaudeNetworkGuard в настройках macOS снимает ограничения и допускает прямой выход в сеть. Закрытие этого окна защиту не снимает."
        alert.addButton(withTitle: "Открыть настройки"); alert.addButton(withTitle: "Отмена")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        if let url = URL(string: "x-apple.systempreferences:com.apple.Profiles-Settings.extension") { NSWorkspace.shared.open(url) }
    }
    private func show(_ error: Error) { status.stringValue = error.localizedDescription; NSAlert(error: error).runModal() }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) { status.stringValue = "Разреши системное расширение в настройках macOS." }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .replace }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if result == .completed { createProfile() } else { status.stringValue = "macOS запросила перезагрузку. Защита ещё не подтверждена." }
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) { pendingConfig = nil; show(error) }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
