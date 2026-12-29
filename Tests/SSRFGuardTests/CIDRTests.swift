import SSRFGuard
import Testing

@Suite struct CIDRTests {
  @Test(arguments: [
    ("198.18.0.84/15", "198.18.0.0", 15),
    ("fc00:3f00::1/18", "fc00::", 18)
  ])
  func normalizesAndRendersNetwork(_ text: String, network: String, prefix: Int) throws {
    // given
    let canonical = "\(network)/\(prefix)"

    // when
    let cidr = try #require(CIDR.parse(text))

    // then
    #expect(cidr.network == ResolvedAddress.parse(network))
    #expect(cidr.prefixLength == prefix)
    #expect(cidr == CIDR.parse(canonical))
    #expect("\(cidr)" == canonical)
  }

  @Test(arguments: [
    "", "not-a-cidr", "198.18.0.0", "198.18.0.0/", "/15", "198.18.0.0/33", "198.18.0.0/-1",
    "198.18.0.0/1.5", "fc00::/129", "198.18.0.0/15/24", "999.1.1.1/8", "198.18.0.0/ 15"
  ])
  func parseRejectsMalformedInput(_ text: String) {
    // given / when / then
    #expect(CIDR.parse(text) == nil, "\(text) must not parse")
  }

  @Test(arguments: [
    ("198.17.255.255", false),
    ("198.18.0.0", true),
    ("198.18.0.84", true),
    ("198.19.255.255", true),
    ("198.20.0.0", false),
    ("10.0.0.1", false),
    ("8.8.8.8", false)
  ])
  func matchesIPv4Block(_ text: String, expected: Bool) throws {
    // given
    let cidr = try #require(CIDR.parse("198.18.0.0/15"))
    let address = try #require(ResolvedAddress.parse(text))

    // when / then
    #expect(cidr.contains(address) == expected)
  }

  @Test func singleHostPrefixMatchesOnlyThatAddress() throws {
    // given
    let cidr = try #require(CIDR.parse("10.8.0.1/32"))

    // when / then
    #expect(cidr.contains(try #require(ResolvedAddress.parse("10.8.0.1"))))
    #expect(cidr.contains(try #require(ResolvedAddress.parse("10.8.0.2"))) == false)
  }

  @Test func zeroPrefixMatchesEveryAddressOfTheFamily() throws {
    // given
    let cidr = try #require(CIDR.parse("0.0.0.0/0"))

    // when / then
    #expect(cidr.contains(try #require(ResolvedAddress.parse("8.8.8.8"))))
    #expect(cidr.contains(try #require(ResolvedAddress.parse("255.255.255.255"))))
  }

  @Test func containsRespectsIPv6PrefixBitsMidByte() throws {
    // given — /18 splits inside the third byte: its top two bits must be 00
    let cidr = try #require(CIDR.parse("fc00::/18"))

    // when / then
    #expect(cidr.contains(try #require(ResolvedAddress.parse("fc00::1"))))
    #expect(cidr.contains(try #require(ResolvedAddress.parse("fc00:3f00::1"))))
    #expect(cidr.contains(try #require(ResolvedAddress.parse("fc00:4000::1"))) == false)
  }

  @Test func containsIsStrictAboutAddressFamily() throws {
    // given — an IPv4-mapped IPv6 form of an in-range v4 address
    let v4Block = try #require(CIDR.parse("198.18.0.0/15"))
    let v6Block = try #require(CIDR.parse("fc00::/18"))

    // when / then — no cross-family or mapped-form matching; a mapped form never matches a v4 block
    #expect(v4Block.contains(try #require(ResolvedAddress.parse("::ffff:198.18.0.84"))) == false)
    #expect(v6Block.contains(try #require(ResolvedAddress.parse("198.18.0.84"))) == false)
  }
}
