import AppKit
import Foundation
import NetworkExtension
import SystemExtensions
import ServiceManagement
import Darwin

final class AppDelegate: NSObject, NSApplicationDelegate, OSSystemExtensionRequestDelegate {
    private var window: NSWindow!
    private let interfaces = NSPopUpButton(frame: .zero, pullsDown: false)
    private let ip = NSTextField(string: "")
    private let optIn = NSButton(checkboxWithTitle: "Запуск для испытаний: защита ещё не подтверждена на Mac", target: nil, action: nil)
    private let login = NSButton(checkboxWithTitle: "Запускать при входе в macOS", target: nil, action: nil)
    private let status = NSTextField(wrappingLabelWithString: "Расширение не запущено. Сетевой защиты нет.")
    private let details = NSTextView()
    private var manager: NETransparentProxyManager?
    private var pendingConfig: GuardConfiguration?
    private var polling: Timer?
    private var extensionID: String { (Bundle.main.bundleIdentifier ?? "invalid") + ".Proxy" }

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildWindow(); refreshInterfaces()
        ip.stringValue = UserDefaults.standard.string(forKey: "expectedPublicIP") ?? ""
        login.state = UserDefaults.standard.bool(forKey: "startAtLogin") ? .on : .off
        loadManager(autoStart: login.state == .on)
        polling = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.updateStatus() }
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(sleeping), name: NSWorkspace.willSleepNotification, object: nil)
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(waking), name: NSWorkspace.didWakeNotification, object: nil)
    }
    private func buildWindow() {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 660, height: 550),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable], backing: .buffered, defer: false)
        window.title = "ClaudeNetworkGuard — версия для испытаний"
        window.isReleasedWhenClosed = false
        let stack = NSStackView(); stack.orientation = .vertical; stack.alignment = .leading; stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        window.contentView!.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: window.contentView!.leadingAnchor, constant: 22),
            stack.trailingAnchor.constraint(equalTo: window.contentView!.trailingAnchor, constant: -22),
            stack.topAnchor.constraint(equalTo: window.contentView!.topAnchor, constant: 22),
            stack.bottomAnchor.constraint(equalTo: window.contentView!.bottomAnchor, constant: -22)])
        let warning = NSTextField(wrappingLabelWithString:
            "Исходная версия для разработки. Проверки при падении расширения, загрузке Mac и DNS ещё не пройдены. Для повседневной защиты пока не использовать.")
        warning.textColor = .systemRed; stack.addArrangedSubview(warning)
        stack.addArrangedSubview(NSTextField(labelWithString: "VPN-интерфейс (utun):"))
        let row = NSStackView(views: [interfaces, button("Обновить список", #selector(refreshInterfaces))]); row.spacing = 10
        stack.addArrangedSubview(row)
        stack.addArrangedSubview(NSTextField(labelWithString: "Ожидаемый внешний IPv4 твоего VPN:"))
        ip.placeholderString = "Укажи доверенный IP при включённом VPN"
        stack.addArrangedSubview(ip)
        ip.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        stack.addArrangedSubview(optIn); stack.addArrangedSubview(login)
        let actions = NSStackView(views: [button("Включить для испытаний", #selector(activate)),
            button("Выключить", #selector(stop)), button("Удалить настройки защиты", #selector(remove))]); actions.spacing = 10
        stack.addArrangedSubview(actions)
        status.font = .boldSystemFont(ofSize: 13); stack.addArrangedSubview(status)
        let scroll = NSScrollView(); scroll.hasVerticalScroller = true; scroll.documentView = details
        details.isEditable = false; details.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        details.autoresizingMask = [.width]; details.isVerticallyResizable = true
        stack.addArrangedSubview(scroll)
        scroll.widthAnchor.constraint(equalTo: stack.widthAnchor).isActive = true
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 130).isActive = true
        window.center(); window.makeKeyAndOrderFront(nil); NSApp.activate(ignoringOtherApps: true)
        let menu = NSMenu(), appItem = NSMenuItem(), submenu = NSMenu()
        submenu.addItem(withTitle: "Завершить ClaudeNetworkGuard", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = submenu; menu.addItem(appItem); NSApp.mainMenu = menu
    }
    private func button(_ title: String, _ action: Selector) -> NSButton {
        NSButton(title: title, target: self, action: action)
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
    @objc private func activate() {
        do {
            guard optIn.state == .on else { throw GuardError.message("Подтверди запуск версии для испытаний.") }
            let config = GuardConfiguration(interfaceName: interfaces.titleOfSelectedItem ?? "", expectedPublicIP: ip.stringValue.trimmingCharacters(in: .whitespacesAndNewlines))
            guard try PolicyEngine().call("validateConfiguration", [config.dictionary])["valid"] as? Bool == true else {
                throw GuardError.message("Выбери utun-интерфейс и укажи действительный внешний IPv4 VPN.")
            }
            guard Bundle.main.bundleURL.path.hasPrefix("/Applications/") else {
                throw GuardError.message("Для испытаний перенеси подписанное приложение в /Applications.")
            }
            pendingConfig = config
            status.stringValue = "Запрашивается подключение системного расширения…"
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
            request.delegate = self; OSSystemExtensionManager.shared.submitRequest(request)
        } catch { show(error) }
    }
    private func loadManager(autoStart: Bool = false, then completion: (() -> Void)? = nil) {
        NETransparentProxyManager.loadAllFromPreferences { managers, error in
            DispatchQueue.main.async {
                if let error { self.show(error); return }
                self.manager = managers?.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == self.extensionID })
                if autoStart, let manager = self.manager, manager.isEnabled,
                   (manager.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["developmentOptIn"] as? Bool == true,
                   manager.connection.status == .disconnected {
                    do { try manager.connection.startVPNTunnel() } catch { self.show(error) }
                }
                completion?(); self.updateStatus()
            }
        }
    }
    private func configure() {
        guard let config = pendingConfig else { return }
        loadManager { [weak self] in
            guard let self else { return }
            do {
                let manager = self.manager ?? NETransparentProxyManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = self.extensionID
                proto.serverAddress = "ClaudeNetworkGuard (local transparent proxy)"
                proto.providerConfiguration = ["configuration": String(decoding: try JSONEncoder().encode(config), as: UTF8.self), "developmentOptIn": true]
                manager.protocolConfiguration = proto
                manager.localizedDescription = "Claude VPN Network Guard (development)"
                manager.isEnabled = true
                self.manager = manager
                manager.saveToPreferences { error in
                    DispatchQueue.main.async {
                        if let error { self.show(error); return }
                        UserDefaults.standard.set(config.interfaceName, forKey: "interfaceName")
                        UserDefaults.standard.set(config.expectedPublicIP, forKey: "expectedPublicIP")
                        manager.loadFromPreferences { error in
                            DispatchQueue.main.async {
                                if let error { self.show(error); return }
                                do {
                                    // Saving a configuration never grants unverified traffic a permit.
                                    try manager.connection.startVPNTunnel()
                                    try self.configureLogin()
                                } catch { self.show(error) }
                            }
                        }
                    }
                }
            } catch { self.show(error) }
        }
    }
    private func configureLogin() throws {
        if login.state == .on { try SMAppService.mainApp.register() }
        else if SMAppService.mainApp.status != .notRegistered { try SMAppService.mainApp.unregister() }
        UserDefaults.standard.set(login.state == .on, forKey: "startAtLogin")
    }
    @objc private func stop() {
        guard confirmDisable() else { return }
        manager?.connection.stopVPNTunnel()
        manager?.isEnabled = false
        manager?.saveToPreferences { error in if let error { DispatchQueue.main.async { self.show(error) } } }
        status.stringValue = "Отключено. Программы могут выходить в сеть напрямую."
    }
    @objc private func remove() {
        guard confirmDisable() else { return }
        manager?.connection.stopVPNTunnel()
        manager?.removeFromPreferences { error in if let error { DispatchQueue.main.async { self.show(error) } } }
        try? SMAppService.mainApp.unregister()
        UserDefaults.standard.set(false, forKey: "startAtLogin")
        let request = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: extensionID, queue: .main)
        request.delegate = self; OSSystemExtensionManager.shared.submitRequest(request)
    }
    private func confirmDisable() -> Bool {
        let alert = NSAlert(); alert.messageText = "Выключить защиту?"
        alert.informativeText = "После отключения перехвата Claude и общие Node/Bun/Python могут выходить в интернет напрямую."
        alert.addButton(withTitle: "Выключить"); alert.addButton(withTitle: "Отмена")
        return alert.runModal() == .alertFirstButtonReturn
    }
    private func updateStatus() {
        guard let manager, manager.connection.status == .connected,
              let session = manager.connection as? NETunnelProviderSession else {
            status.stringValue = "Расширение не подключено. Защита не подтверждена."; return
        }
        do {
            try session.sendProviderMessage(Data("status".utf8)) { response in
                DispatchQueue.main.async {
                    guard let response,
                          let object = (try? JSONSerialization.jsonObject(with: response)) as? [String: Any] else {
                        self.status.stringValue = "Нет ответа расширения. Защита не подтверждена."; return
                    }
                    let active = object["state"] as? String == "VPN_ONLY_DEVELOPMENT"
                    self.status.stringValue = active ? "Соединения через VPN — режим испытаний" : "Соединения защищённых программ заблокированы"
                    self.details.string = String(data: (try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys])) ?? Data(), encoding: .utf8) ?? ""
                }
            }
        } catch { status.stringValue = "Нет связи с расширением. Защита не подтверждена." }
    }
    @objc private func sleeping() { status.stringValue = "Сон: требуется новая проверка VPN после пробуждения." }
    @objc private func waking() { refreshInterfaces(); updateStatus() }
    private func show(_ error: Error) {
        status.stringValue = error.localizedDescription
        let alert = NSAlert(error: error); alert.runModal()
    }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        status.stringValue = "Разреши системное расширение в настройках macOS."
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .replace }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if request.identifier == extensionID, pendingConfig != nil {
            if result == .completed { configure(); pendingConfig = nil }
            else { status.stringValue = "macOS запросила перезагрузку. Защита пока не подтверждена." }
        } else { status.stringValue = "Запрос удаления расширения обработан macOS." }
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) { pendingConfig = nil; show(error) }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}
