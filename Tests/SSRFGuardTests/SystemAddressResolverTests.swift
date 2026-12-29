import SSRFGuard
import Testing

@Suite struct SystemAddressResolverTests {
  @Test func resolvesTheLoopbackNameWithoutTheNetwork() async throws {
    // given — "localhost" resolves locally; this pins the getaddrinfo plumbing
    let resolver = SystemAddressResolver()
    let classifier = EgressClassifier()

    // when
    let addresses = try await resolver.resolve(host: "localhost")

    // then
    #expect(addresses.isEmpty == false)
    #expect(addresses.allSatisfy { address in classifier.isAllowed(address) == false })
  }

  @Test func resolvesAnIPv4LiteralInHostByteOrder() async throws {
    // given
    let resolver = SystemAddressResolver()

    // when
    let addresses = try await resolver.resolve(host: "127.0.0.1")

    // then
    #expect(addresses == [.ipv4(0x7F00_0001)])
  }
}
