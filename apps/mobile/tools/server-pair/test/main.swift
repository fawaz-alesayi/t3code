import Foundation
import Network

func check(_ condition: Bool, _ message: String) {
  if !condition { print(message); exit(1) }
}

for (text, expected) in [
  ("192.168.1.7", true), ("172.16.0.4", true), ("10.0.0.8", true),
  ("100.64.0.1", true), ("100.127.255.255", true), ("100.128.0.1", false),
  ("172.32.0.1", false), ("169.254.1.1", false), ("127.0.0.1", false), ("8.8.8.8", false),
] {
  check(PairingChannel.isPrivate(IPv4Address(text)!) == expected, "Unexpected IP policy for \(text)")
}

let key = Data(repeating: 42, count: 32)
let listener = try NWListener(using: PairingChannel.parameters(key))
let offer = PairingChannel.Offer(label: "Test", environmentId: UUID(), port: 3773)
var client: NWConnection?
var peer: NWConnection?
var attempt = 0

func connect() {
  guard let port = listener.port else { exit(1) }
  let candidate = attempt == 0 ? Data(repeating: 17, count: 32) : key
  let connection = NWConnection(host: "127.0.0.1", port: port, using: PairingChannel.parameters(candidate))
  client = connection
  connection.start(queue: .main)
  if attempt == 1 {
    connection.send(content: Data([0xff, 0xff]), completion: .idempotent)
  } else {
    PairingChannel.send(offer, on: connection) { _ in }
  }
}

listener.newConnectionHandler = { connection in
  peer = connection
  connection.start(queue: .main)
  PairingChannel.receive(PairingChannel.Offer.self, on: connection) { received in
    connection.cancel()
    client?.cancel()
    if attempt < 2 {
      check(received == nil, "Accepted a wrong key or oversized frame")
      attempt += 1
      connect()
    } else {
      check(received?.environmentId == offer.environmentId, "Authenticated message failed")
      print("PASS: IP policy, wrong key, oversized frame, authenticated TLS message")
      exit(0)
    }
  }
}
listener.stateUpdateHandler = { state in
  if case .ready = state { connect() }
}
listener.start(queue: .main)
DispatchQueue.main.asyncAfter(deadline: .now() + 10) { print("Test timed out"); exit(1) }
dispatchMain()
