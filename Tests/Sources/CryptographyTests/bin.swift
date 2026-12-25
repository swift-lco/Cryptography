import TestFlows

@main
enum CryptographyTestsMain {
    static func main() async {
        await TestFlowCLI.run(CryptographyFlowSuite.suite)
    }
}

enum CryptographyFlowSuite {
    static let suite = TestSuite("cryptography", title: "Cryptography flow tests", tests: [
        trustedRootsFlow,
    ])
}
