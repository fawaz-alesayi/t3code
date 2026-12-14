import ExpoModulesCore
import Foundation
import Network
import Security
import UIKit

// A development installation enrolls one Mac over Xcode's paired-device transport.
// Never bundle the key, publish it in Bonjour or make it visible to JavaScript.
private func pairingKey() -> Data? {
  let query: [CFString: Any] = [
    kSecClass: kSecClassGenericPassword,
    kSecAttrService: "T3Voice.ServerPairing.v1",
    kSecAttrAccount: "host",
  ]
  let incoming = URL.libraryDirectory.appending(path: "Caches/t3voice-enroll.bin")
  if FileManager.default.fileExists(atPath: incoming.path) {
    defer { try? FileManager.default.removeItem(at: incoming) }
    guard let key = try? Data(contentsOf: incoming), key.count == 32 else { return nil }
    let attributes: [CFString: Any] = [
      kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      kSecValueData: key,
    ]
    let status = SecItemAdd(query.merging(attributes) { _, new in new } as CFDictionary, nil)
    if status == errSecDuplicateItem {
      guard SecItemUpdate(query as CFDictionary, attributes as CFDictionary) == errSecSuccess else { return nil }
    } else if status != errSecSuccess { return nil }
    return key
  }
  var result: CFTypeRef?
  var search = query
  search[kSecReturnData] = true
  guard SecItemCopyMatching(search as CFDictionary, &result) == errSecSuccess,
        let key = result as? Data, key.count == 32 else { return nil }
  return key
}

public final class T3ServerPairingModule: Module {
  private var listener: NWListener?
  private var candidates: [NWConnection] = []
  private var peer: NWConnection?
  private var pending: Promise?
  private var request: String?
  private var receiptId: String?
  private var expiry: DispatchWorkItem?

  public func definition() -> ModuleDefinition {
    Name("T3ServerPairing")
    OnCreate { _ = pairingKey() }
    AsyncFunction("listen") { (promise: Promise) in
      self.listen(promise)
    }.runOnQueue(.main)
    AsyncFunction("cancel") {
      self.stop()
    }.runOnQueue(.main)
    AsyncFunction("accept") { (id: String, proof: String, promise: Promise) in
      guard let peer = self.peer, self.request == id, self.pending == nil,
            UIApplication.shared.applicationState == .active else {
        promise.reject("expired", "Request expired.")
        return
      }
      self.request = nil
      self.pending = promise
      self.setTimeout(25)
      PairingChannel.send(PairingChannel.Approval(proof: proof), on: peer) { [weak self] sent in
        guard let self, self.peer === peer else { return }
        guard sent else { self.stop(); return }
        PairingChannel.receive(PairingChannel.Session.self, on: peer) { [weak self] session in
          guard let self, self.peer === peer else { return }
          guard let session, !session.accessToken.isEmpty, session.lifetime > 0,
                UIApplication.shared.applicationState == .active else { self.stop(); return }
          self.pending = nil
          self.receiptId = id
          promise.resolve(["accessToken": session.accessToken, "lifetime": String(session.lifetime)])
        }
      }
    }.runOnQueue(.main)
    AsyncFunction("complete") { (id: String, saved: Bool, promise: Promise) in
      guard let peer = self.peer, self.receiptId == id else { promise.resolve(); return }
      self.receiptId = nil
      PairingChannel.send(PairingChannel.Receipt(saved: saved), on: peer) { [weak self] _ in
        if self?.peer === peer { self?.stop() }
        promise.resolve()
      }
    }.runOnQueue(.main)
    OnAppEntersBackground { self.stop() }
    OnDestroy { DispatchQueue.main.async { self.stop() } }
  }

  private func listen(_ promise: Promise) {
    stop()
    guard let key = pairingKey() else {
      promise.reject("not_enrolled", "No paired Mac.")
      return
    }
    pending = promise
    guard UIApplication.shared.applicationState == .active,
          let server = try? NWListener(using: PairingChannel.parameters(key), on: PairingChannel.port)
    else { stop(); return }
    listener = server
    server.service = NWListener.Service(name: UUID().uuidString, type: PairingChannel.service)
    server.stateUpdateHandler = { [weak self, weak server] state in
      guard let self, let server, self.listener === server else { return }
      switch state {
      case .failed, .waiting(.dns(_)): self.stop("network")
      default: break
      }
    }
    server.newConnectionHandler = { [weak self, weak server] connection in
      guard let self, let server, self.listener === server, self.candidates.count < 4,
            case let .hostPort(.ipv4(address), _) = connection.endpoint,
            PairingChannel.isPrivate(address) else { connection.cancel(); return }
      self.receiveRequest(connection, address: address)
    }
    setTimeout(90)
    server.start(queue: .main)
  }

  private func receiveRequest(_ connection: NWConnection, address: IPv4Address) {
    candidates.append(connection)
    connection.start(queue: .main)
    DispatchQueue.main.asyncAfter(deadline: .now() + 6) { [weak self, weak connection] in
      guard let self, let connection else { return }
      if self.peer !== connection { self.drop(connection) }
    }
    PairingChannel.receive(PairingChannel.Offer.self, on: connection) { [weak self] offer in
      guard let self, self.candidates.contains(where: { $0 === connection }) else { return }
      guard let offer, offer.port > 0, (1...80).contains(offer.label.count),
            offer.label.rangeOfCharacter(from: .controlCharacters) == nil else {
        self.drop(connection)
        return
      }
      self.peer = connection
      self.closeListener()
      let id = UUID().uuidString
      self.request = id
      let ip = address.rawValue.map { String($0) }.joined(separator: ".")
      self.pending?.resolve([
        "id": id, "label": offer.label, "environmentId": offer.environmentId.uuidString.lowercased(),
        "host": "http://\(ip):\(offer.port)", "port": String(offer.port),
      ])
      self.pending = nil
    }
  }

  private func setTimeout(_ seconds: Int) {
    expiry?.cancel()
    let work = DispatchWorkItem { [weak self] in self?.stop("expired") }
    expiry = work
    DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(seconds), execute: work)
  }

  private func drop(_ connection: NWConnection) {
    candidates.removeAll { $0 === connection }
    connection.cancel()
  }

  private func closeListener() {
    listener?.cancel()
    listener = nil
    for candidate in candidates where candidate !== peer { candidate.cancel() }
    candidates.removeAll()
  }

  private func stop(_ code: String = "cancelled") {
    expiry?.cancel()
    expiry = nil
    closeListener()
    peer?.cancel()
    peer = nil
    request = nil
    receiptId = nil
    pending?.reject(code, "Pairing stopped.")
    pending = nil
  }
}
