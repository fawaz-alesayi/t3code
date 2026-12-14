import Foundation
import Network
import Security

enum PairingChannel {
  static let service = "_t3voice._tcp"
  static let port: NWEndpoint.Port = 43773

  // A separate, random 256-bit key for each phone. Only allow PSK, never certificate fallback.
  static func parameters(_ key: Data) -> NWParameters {
    precondition(key.count == 32)
    let tls = NWProtocolTLS.Options()
    let options = tls.securityProtocolOptions
    let identity = Data("t3-voice-pair-v1".utf8)
    sec_protocol_options_add_pre_shared_key(options,
      key.withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData,
      identity.withUnsafeBytes { DispatchData(bytes: $0) } as __DispatchData)
    sec_protocol_options_set_verify_block(options, { _, _, complete in complete(false) }, .main)
    sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
    sec_protocol_options_set_max_tls_protocol_version(options, .TLSv12)
    sec_protocol_options_append_tls_ciphersuite(options, tls_ciphersuite_t(rawValue: UInt16(TLS_PSK_WITH_AES_128_GCM_SHA256))!)
    let parameters = NWParameters(tls: tls)
    (parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
    parameters.includePeerToPeer = false
    return parameters
  }

  static func isPrivate(_ ip: IPv4Address) -> Bool {
    let b = ip.rawValue
    return b[0] == 10 || (b[0] == 172 && (16...31).contains(b[1]))
      || (b[0] == 192 && b[1] == 168) || (b[0] == 100 && (64...127).contains(b[1]))
  }

  struct Offer: Codable { let label: String; let environmentId: UUID; let port: UInt16 }
  struct Approval: Codable { let proof: String }
  struct Receipt: Codable { let saved: Bool }
  struct Session: Codable { let accessToken: String; let lifetime: Int }

  static func send<T: Encodable>(_ value: T, on connection: NWConnection,
                                 then complete: @escaping (Bool) -> Void) {
    guard let data = try? JSONEncoder().encode(value), (1...16384).contains(data.count) else {
      complete(false)
      return
    }
    var size = UInt16(data.count).bigEndian
    let header = withUnsafeBytes(of: &size) { Data($0) }
    connection.send(content: header + data, completion: .contentProcessed { complete($0 == nil) })
  }

  static func receive<T: Decodable & Sendable>(_ type: T.Type, on connection: NWConnection,
                                    then complete: @escaping (T?) -> Void) {
    connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { data, _, _, error in
      guard error == nil, let data, data.count == 2 else { complete(nil); return }
      let size = Int(data[0]) * 256 + Int(data[1])
      guard (1...16384).contains(size) else { complete(nil); return }
      connection.receive(minimumIncompleteLength: size, maximumLength: size) { data, _, _, error in
        guard error == nil, let data, data.count == size else { complete(nil); return }
        complete(try? JSONDecoder().decode(type, from: data))
      }
    }
  }
}
