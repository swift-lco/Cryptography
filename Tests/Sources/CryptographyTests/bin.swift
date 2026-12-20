import TestFlows

@main
enum CryptographyTestsMain {
    static func main() async {
        await TestFlowCLI.run(
            suite: CryptographyFlowSuite.self
        )
    }
}

enum CryptographyFlowSuite: TestFlowRegistry {
    static let title = "Cryptography flow tests"

    static let flows: [TestFlow] = [
        trustedRootsFlow,
    ]
}
