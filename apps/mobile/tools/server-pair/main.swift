// One-shot companion to the main T3 desktop server. No server modifications or listening ports.
import Foundation
import Network
import Security

func finish(_ message: String, success: Bool = false) -> Never {
  print(message)
  exit(success ? 0 : 1)
}

let files = FileManager.default
let home = files.homeDirectoryForCurrentUser
let root = home.appendingPathComponent(".t3")
let trust = home.appendingPathComponent(".config/t3-voice")
let keyFile = trust.appendingPathComponent("phone.key")
let arguments = Array(CommandLine.arguments.dropFirst())

func run(_ executable: String, _ arguments: [String]) throws -> Data {
  let child = Process()
  child.executableURL = URL(fileURLWithPath: executable)
  child.arguments = arguments
  child.standardInput = FileHandle.nullDevice
  child.standardError = FileHandle.nullDevice
  let output = Pipe()
  child.standardOutput = output
  try child.run()
  let data = output.fileHandleForReading.readDataToEndOfFile()
  child.waitUntilExit()
  guard child.terminationStatus == 0 else { throw Failure.command }
  return data
}

enum Failure: Error { case command, server, exchange }

func enroll(_ device: String) throws {
  guard UUID(uuidString: device) != nil else { throw Failure.command }
  try files.createDirectory(at: trust, withIntermediateDirectories: true,
                            attributes: [.posixPermissions: 0o700])
  var bytes = [UInt8](repeating: 0, count: 32)
  guard SecRandomCopyBytes(kSecRandomDefault, 32, &bytes) == errSecSuccess else { throw Failure.command }
  let temporary = trust.appendingPathComponent(UUID().uuidString)
  try Data(bytes).write(to: temporary, options: .withoutOverwriting)
  defer { try? files.removeItem(at: temporary) }
  _ = try run("/usr/bin/xcrun", ["devicectl", "device", "copy", "to", "--timeout", "25",
    "--device", device, "--domain-type", "appDataContainer", "--domain-identifier", "sa.fawaz.t3voice",
    "--source", temporary.path, "--destination", "Library/Caches/t3voice-enroll.bin"])
  guard rename(temporary.path, keyFile.path) == 0 else { throw Failure.command }
}

struct ServerState: Decodable { let port: UInt16; let pid: Int32 }
struct Descriptor: Decodable {
  struct Capabilities: Decodable { let accessTokenRenewal: Bool }
  let label: String
  let environmentId: UUID
  let capabilities: Capabilities
}
struct Grant: Decodable { let credential: String }
struct Access: Decodable { let token_type: String; let access_token: String; let expires_in: Int }

final class NoRedirects: NSObject, URLSessionTaskDelegate {
  func urlSession(_ session: URLSession, task: URLSessionTask,
                  willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                  completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
    completionHandler(nil)
  }
}

let config = URLSessionConfiguration.ephemeral
config.connectionProxyDictionary = [:]
config.timeoutIntervalForRequest = 6
config.httpShouldSetCookies = false
let http = URLSession(configuration: config, delegate: NoRedirects(), delegateQueue: nil)

func read<T: Decodable>(_ type: T.Type, request: URLRequest) async throws -> T {
  let (data, response) = try await http.data(for: request)
  guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw Failure.server }
  return try JSONDecoder().decode(type, from: data)
}

func localOffer() async throws -> PairingChannel.Offer {
  let state = try JSONDecoder().decode(ServerState.self,
    from: Data(contentsOf: root.appendingPathComponent("userdata/server-runtime.json")))
  guard state.pid > 0, kill(state.pid, 0) == 0 else { throw Failure.server }
  let expected = try String(contentsOf: root.appendingPathComponent("userdata/environment-id"),
                            encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
  let url = URL(string: "http://127.0.0.1:\(state.port)/.well-known/t3/environment")!
  let descriptor = try await read(Descriptor.self, request: URLRequest(url: url))
  guard descriptor.environmentId == UUID(uuidString: expected), descriptor.capabilities.accessTokenRenewal
  else { throw Failure.server }
  return .init(label: descriptor.label, environmentId: descriptor.environmentId, port: state.port)
}

// Never put a bootstrap token into an argument, log, DNS record, or LAN request.
func exchange(_ approval: PairingChannel.Approval, for offer: PairingChannel.Offer) async throws -> PairingChannel.Session {
  let current = try await localOffer()
  guard current.port == offer.port, current.environmentId == offer.environmentId,
        approval.proof.range(of: #"^[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+$"#,
                             options: .regularExpression) != nil else { throw Failure.exchange }
  let data = try run(root.appendingPathComponent("bin/t3").path,
    ["auth", "pairing", "create", "--base-dir", root.path, "--ttl", "30s", "--label", "T3 Voice", "--json"])
  let grant = try JSONDecoder().decode(Grant.self, from: data)
  var request = URLRequest(url: URL(string: "http://127.0.0.1:\(offer.port)/oauth/token")!)
  request.httpMethod = "POST"
  request.setValue(approval.proof, forHTTPHeaderField: "DPoP")
  request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
  var form = URLComponents()
  form.queryItems = [
    URLQueryItem(name: "grant_type", value: "urn:ietf:params:oauth:grant-type:token-exchange"),
    URLQueryItem(name: "subject_token_type", value: "urn:t3:params:oauth:token-type:environment-bootstrap"),
    URLQueryItem(name: "requested_token_type", value: "urn:ietf:params:oauth:token-type:access_token"),
    URLQueryItem(name: "client_label", value: "T3 Voice"),
    URLQueryItem(name: "client_device_type", value: "mobile"),
    URLQueryItem(name: "client_os", value: "iOS"),
    URLQueryItem(name: "subject_token", value: grant.credential),
  ]
  request.httpBody = form.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B").data(using: .utf8)
  let access = try await read(Access.self, request: request)
  guard access.token_type == "DPoP", access.expires_in > 0, !access.access_token.isEmpty
  else { throw Failure.exchange }
  return .init(accessToken: access.access_token, lifetime: access.expires_in)
}

final class Sender {
  let key: Data
  let offer: PairingChannel.Offer
  var browser: NWBrowser?
  var attempts: [NWEndpoint: NWConnection] = [:]
  var chosen: NWConnection?
  init(key: Data, offer: PairingChannel.Offer) { self.key = key; self.offer = offer }

  func start(_ target: IPv4Address?) {
    DispatchQueue.main.asyncAfter(deadline: .now() + 90) { finish("Request timed out.") }
    if let target {
      connect(.hostPort(host: .ipv4(target), port: PairingChannel.port))
      return
    }
    let discovery = NWBrowser(for: .bonjour(type: PairingChannel.service, domain: "local."), using: .tcp)
    browser = discovery
    discovery.browseResultsChangedHandler = { [weak self] results, _ in
      for result in results { self?.connect(result.endpoint) }
    }
    discovery.stateUpdateHandler = { state in
      if case .failed = state { finish("Bonjour unavailable. Check Local Network access.") }
    }
    discovery.start(queue: .main)
  }

  func connect(_ endpoint: NWEndpoint) {
    guard chosen == nil, attempts[endpoint] == nil, attempts.count < 6 else { return }
    let connection = NWConnection(to: endpoint, using: PairingChannel.parameters(key))
    attempts[endpoint] = connection
    connection.stateUpdateHandler = { [weak self, weak connection] state in
      guard let self, let connection else { return }
      switch state {
      case .ready:
        guard self.chosen == nil,
              case let .hostPort(.ipv4(ip), _) = connection.currentPath?.remoteEndpoint,
              PairingChannel.isPrivate(ip) else { connection.cancel(); return }
        self.chosen = connection
        self.browser?.cancel()
        for other in self.attempts.values where other !== connection { other.cancel() }
        self.request(connection)
      case .failed, .cancelled:
        self.attempts[endpoint] = nil
        if self.chosen === connection || (self.browser == nil && self.chosen == nil) {
          finish("Phone unavailable or request closed. No retry was made.")
        }
      default: break
      }
    }
    connection.start(queue: .main)
  }

  func request(_ connection: NWConnection) {
    PairingChannel.send(offer, on: connection) { sent in
      guard sent else { finish("Could not send request.") }
      print("Request sent. Accept or decline on the iPhone.")
      PairingChannel.receive(PairingChannel.Approval.self, on: connection) { approval in
        guard let approval else { finish("Declined, cancelled, or expired.") }
        Task {
          do {
            let session = try await exchange(approval, for: self.offer)
            PairingChannel.send(session, on: connection) { delivered in
              guard delivered else { finish("Delivery failed. Check the T3 Voice session on the Mac.") }
              // A local send completion is not delivery. Keep TLS open until the iPhone saves the session.
              PairingChannel.receive(PairingChannel.Receipt.self, on: connection) { receipt in
                guard let receipt else { finish("No receipt from phone. Check Environments and server sessions.") }
                guard receipt.saved else { finish("Phone could not save the session. Check server sessions.") }
                finish("T3 Voice saved the environment.", success: true)
              }
            }
          } catch { finish("Could not issue a phone-bound T3 session.") }
        }
      }
    }
  }
}

umask(0o077)
setbuf(stdout, nil)
if arguments.count == 2, arguments[0] == "--enroll" {
  do {
    try enroll(arguments[1])
    finish("Enrollment delivered. Open T3 Voice on that iPhone.", success: true)
  } catch { finish("Enrollment failed. Check the Xcode device ID and installed app.") }
}
let target: IPv4Address?
if arguments.isEmpty {
  target = nil
} else if arguments.count == 2, arguments[0] == "--phone",
          let ip = IPv4Address(arguments[1]), PairingChannel.isPrivate(ip) {
  target = ip
} else {
  finish("Usage: t3-voice-pair [--phone <private IPv4>] | --enroll <Xcode device UUID>")
}
guard let key = try? Data(contentsOf: keyFile), key.count == 32 else { finish("Enroll your iPhone first.") }
var sender: Sender?
Task { @MainActor in
  do {
    let active = Sender(key: key, offer: try await localOffer())
    sender = active
    print("Waiting for T3 Voice. Open Settings → Environments → + → Pair via server request.")
    active.start(target)
  } catch { finish("Start your main T3 desktop server and enable Network access first.") }
}
dispatchMain()
